from flask import Flask, render_template, request, session, redirect, url_for, flash
import secrets
import os
import base64
from datetime import datetime, timedelta
from auth import hash_password, verify_password
from firebase import users_collection, db
from email_utils import generate_otp, send_otp_email
from crypto import (
    encrypt_aes, decrypt_aes, rsa_encrypt_key,
    create_signature, verify_signature,
    serialize_private_key, generate_rsa_key_pair
)

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# Visitor requests collection
requests_collection = db.collection("visitor_requests")

# === PASTE YOUR SECURITY PUBLIC KEY HERE (from generate_keys.py) ===
# Run generate_keys.py once, copy the "Security Public Key" output, and paste below
SECURITY_PUBLIC_KEY_PEM = """
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAw7x848xeAd9kT0OXjWnu
N7ZFTj1PeEpUsDomRW79EsMLUuIDcWUM/rJi3jf5tq2X/psC/axn+Kf2kab5K6Yb
D9kXnm/w1ct3DZmOk+0fkXGQ6xdMvstsgqUrP/MkrUN7F9ybU0KkcY5tBm0PZ4AE
whQuj4GwEYdsPN45UwznVNNZjl+Dc6s75vtUEdLNdPUfAOrv1d9772CiLBa7yJha
u9BLgpLpq6Mq2pQpXnkYxw6CMNjSi4hqm6tdhhHz2LnXPOQK6a3dde+xJAJLQYJw
b8s3QwNG8sYnr7CiU+R2BDAKN/l6PLALe8qW1l5n7QXrbLbyB1xubQKYPIs00qJi
cwIDAQAB
-----END PUBLIC KEY-----
""".strip()

# If you haven't generated it yet, run the script and paste it here!
# This key is used to encrypt the AES key — only Security can decrypt in theory

@app.route("/")
def index():
    if 'user' not in session:
        return redirect(url_for('login'))
    
    role = session['user']['role']
    if role == "Student":
        return redirect(url_for('student_dashboard'))
    elif role == "Security":
        return redirect(url_for('security_dashboard'))
    elif role == "Warden":
        return redirect(url_for('warden_dashboard'))
    else:
        flash("Invalid role", "error")
        return redirect(url_for('logout'))

# ==================== AUTHENTICATION ROUTES ====================

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        email = request.form["email"].lower()
        password = request.form["password"]
        role = request.form["role"]

        for user in users_collection.stream():
            data = user.to_dict()
            if data.get("username") == username or data.get("email") == email:
                flash("Username or email already registered!", "error")
                return redirect(url_for('register'))

        hashed = hash_password(password)
        users_collection.document(username).set({
            "username": username,
            "email": email,
            "password_hash": hashed,
            "role": role
        })

        flash("Registration successful! Please login.", "success")
        return redirect(url_for('login'))

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        user_doc = users_collection.document(username).get()
        if not user_doc.exists:
            flash("Invalid username or password", "error")
            return redirect(url_for('login'))

        user_data = user_doc.to_dict()
        if not verify_password(user_data.get("password_hash"), password):
            flash("Invalid username or password", "error")
            return redirect(url_for('login'))

        email = user_data.get("email")
        if not email:
            flash("Account missing email. Please re-register.", "error")
            return redirect(url_for('register'))

        otp = generate_otp()
        if send_otp_email(email, otp):
            session['pending_user'] = {
                "username": username,
                "role": user_data["role"],
                "otp": otp,
                "otp_expiry": (datetime.now() + timedelta(minutes=5)).timestamp()
            }
            flash("OTP sent to your email!", "info")
            return redirect(url_for('otp_verify'))
        else:
            flash("Failed to send OTP. Check Gmail settings.", "error")

    return render_template("login.html")

@app.route("/otp", methods=["GET", "POST"])
def otp_verify():
    if 'pending_user' not in session:
        return redirect(url_for('login'))

    if request.method == "POST":
        entered_otp = request.form["otp"]
        pending = session['pending_user']

        if datetime.now().timestamp() > pending['otp_expiry']:
            flash("OTP expired!", "error")
            session.pop('pending_user', None)
            return redirect(url_for('login'))

        if entered_otp == pending['otp']:
            session['user'] = {
                "username": pending['username'],
                "role": pending['role']
            }
            session.pop('pending_user', None)
            flash("Login successful!", "success")
            return redirect(url_for('index'))
        else:
            flash("Invalid OTP", "error")

    return render_template("otp.html")

# ==================== STUDENT DASHBOARD & REQUEST (WITH ENCRYPTION) ====================

@app.route("/student")
def student_dashboard():
    if 'user' not in session or session['user']['role'] != "Student":
        return render_template("access_denied.html")
    
    username = session['user']['username']
    requests = []
    for doc in requests_collection.where("submitted_by", "==", username).stream():
        data = doc.to_dict()
        data['id'] = doc.id
        requests.append(data)
    
    return render_template("student_dashboard.html", requests=requests)

@app.route("/student/request", methods=["GET", "POST"])
def student_request():
    if 'user' not in session or session['user']['role'] != "Student":
        return render_template("access_denied.html")

    if request.method == "POST":
        visitor_name = request.form["visitor_name"]
        visitor_phone = request.form["visitor_phone"]
        purpose = request.form["purpose"]
        visit_date = request.form["visit_date"]
        stay_required = request.form.get("stay_required") == "true"
        stay_duration = request.form.get("stay_duration_days")

        if stay_required and (not stay_duration or not stay_duration.isdigit()):
            flash("Please enter valid stay duration", "error")
            return render_template("student_dashboard.html", show_form=True)

        # === HYBRID ENCRYPTION ===
        aes_key = os.urandom(32)  # Random 256-bit AES key
        sensitive_data = f"{visitor_name}|{visitor_phone}|{purpose}|{visit_date}"
        encrypted_data = encrypt_aes(sensitive_data, aes_key)  # AES-CBC
        encrypted_aes_key = rsa_encrypt_key(aes_key, SECURITY_PUBLIC_KEY_PEM)  # RSA-OAEP

        # Final Base64 payload for storage
        payload = base64.b64encode(encrypted_data.encode('utf-8')).decode('utf-8')

        requests_collection.add({
            "encrypted_payload": payload,
            "encrypted_aes_key": encrypted_aes_key,
            "stay_required": stay_required,
            "stay_duration_days": int(stay_duration) if stay_required else None,
            "submitted_by": session['user']['username'],
            "campus_status": "pending",
            "hostel_stay_status": None,
            "timestamp": datetime.now()
        })

        flash("Request submitted securely with encryption!", "success")
        return redirect(url_for('student_dashboard'))

    return render_template("student_dashboard.html", show_form=True)

@app.route("/student/delete/<request_id>")
def student_delete_request(request_id):
    if 'user' not in session or session['user']['role'] != "Student":
        return render_template("access_denied.html")
    
    username = session['user']['username']
    req_doc = requests_collection.document(request_id).get()
    if not req_doc.exists:
        flash("Request not found.", "error")
        return redirect(url_for('student_dashboard'))
    
    req_data = req_doc.to_dict()
    if req_data.get("submitted_by") != username:
        flash("You can only delete your own requests!", "error")
        return render_template("access_denied.html")
    
    if req_data.get("campus_status") != "pending":
        flash("Cannot delete request after Security review.", "error")
        return redirect(url_for('student_dashboard'))
    
    requests_collection.document(request_id).delete()
    flash("Request deleted successfully.", "success")
    return redirect(url_for('student_dashboard'))

# ==================== SECURITY DASHBOARD (WITH DIGITAL SIGNATURE) ====================

@app.route("/security")
def security_dashboard():
    if 'user' not in session or session['user']['role'] != "Security":
        return render_template("access_denied.html")
    
    pending_requests = [doc.to_dict() | {"id": doc.id} for doc in requests_collection.where("campus_status", "==", "pending").stream()]
    approved_requests = [doc.to_dict() | {"id": doc.id} for doc in requests_collection.where("campus_status", "==", "approved").stream()]
    rejected_requests = [doc.to_dict() | {"id": doc.id} for doc in requests_collection.where("campus_status", "==", "rejected").stream()]
    
    return render_template("security_dashboard.html",
                         pending=pending_requests,
                         approved=approved_requests,
                         rejected=rejected_requests)

@app.route("/security/approve/<request_id>")
def security_approve(request_id):
    if 'user' not in session or session['user']['role'] != "Security":
        return render_template("access_denied.html")
    
    req_doc = requests_collection.document(request_id).get()
    if not req_doc.exists or req_doc.to_dict().get("campus_status") != "pending":
        flash("Invalid or already processed request.", "error")
        return redirect(url_for('security_dashboard'))

    # Generate one-time private key for demo (in real: load from secure storage)
    private_key, _ = generate_rsa_key_pair()
    approval_message = f"APPROVED|{request_id}|{session['user']['username']}|{datetime.now().isoformat()}"
    signature = create_signature(approval_message, serialize_private_key(private_key))

    requests_collection.document(request_id).update({
        "campus_status": "approved",
        "approved_by_security": session['user']['username'],
        "security_approval_time": datetime.now(),
        "digital_signature": signature,
        "signature_message": approval_message
    })
    flash("Campus entry approved with digital signature!", "success")
    return redirect(url_for('security_dashboard'))

@app.route("/security/reject/<request_id>")
def security_reject(request_id):
    if 'user' not in session or session['user']['role'] != "Security":
        return render_template("access_denied.html")
    
    requests_collection.document(request_id).update({
        "campus_status": "rejected",
        "rejected_by_security": session['user']['username'],
        "security_rejection_time": datetime.now()
    })
    flash("Campus entry rejected.", "info")
    return redirect(url_for('security_dashboard'))

# ==================== WARDEN DASHBOARD (WITH SIGNATURE VERIFICATION) ====================

@app.route("/warden")
def warden_dashboard():
    if 'user' not in session or session['user']['role'] != "Warden":
        return render_template("access_denied.html")
    
    approved_requests = []
    for doc in requests_collection.where("campus_status", "==", "approved").stream():
        data = doc.to_dict()
        data["id"] = doc.id
        
        # Verify digital signature using Security's public key
        sig = data.get("digital_signature")
        msg = data.get("signature_message")
        if sig and msg and verify_signature(msg, sig, SECURITY_PUBLIC_KEY_PEM):
            data["signature_valid"] = True
        else:
            data["signature_valid"] = False
        
        approved_requests.append(data)
    
    return render_template("warden_dashboard.html", requests=approved_requests)

@app.route("/warden/approve_stay/<request_id>", methods=["GET", "POST"])
def warden_approve_stay(request_id):
    if 'user' not in session or session['user']['role'] != "Warden":
        return render_template("access_denied.html")
    
    req_doc = requests_collection.document(request_id).get()
    if not req_doc.exists or req_doc.to_dict().get("campus_status") != "approved":
        flash("Invalid request or not approved by Security.", "error")
        return redirect(url_for('warden_dashboard'))

    req_data = req_doc.to_dict()
    req_data["id"] = request_id

    if request.method == "POST":
        room_number = request.form.get("room_number")
        stay_till = request.form.get("stay_till")
        remarks = request.form.get("remarks", "")

        if not room_number or not stay_till:
            flash("Room and date required.", "error")
            return render_template("warden_approve_form.html", request=req_data)

        requests_collection.document(request_id).update({
            "hostel_stay_status": "approved",
            "room_number": room_number,
            "stay_till": stay_till,
            "warden_remarks": remarks,
            "approved_by_warden": session['user']['username'],
            "warden_approval_time": datetime.now()
        })
        flash("Hostel stay approved!", "success")
        return redirect(url_for('warden_dashboard'))

    return render_template("warden_approve_form.html", request=req_data)

@app.route("/warden/reject_stay/<request_id>")
def warden_reject_stay(request_id):
    if 'user' not in session or session['user']['role'] != "Warden":
        return render_template("access_denied.html")
    
    requests_collection.document(request_id).update({
        "hostel_stay_status": "rejected",
        "warden_remarks": "Hostel stay denied by Warden",
        "rejected_by_warden": session['user']['username']
    })
    flash("Hostel stay rejected.", "info")
    return redirect(url_for('warden_dashboard'))

# ==================== UTILITY ROUTES ====================

@app.route("/access-denied")
def access_denied():
    return render_template("access_denied.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out successfully", "info")
    return redirect(url_for('login'))

if __name__ == "__main__":
    app.run(debug=True)