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
    create_signature, verify_signature
)

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# Visitor requests collection
requests_collection = db.collection("visitor_requests")

# Security's RSA Key Pair (used for signing approvals)
# IMPORTANT: In production, store private key in secure vault (e.g., AWS KMS, Azure Key Vault)
# FIX: Generated matching key pair using generate_keys.py - ensures signature verification works
SECURITY_PUBLIC_KEY_PEM = """
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2GNB8E5RMd6zpaOeepBp
e3XWcH4BUG7z5tr0zqz0+IBGhB1Q3N6i5bbOIFIAy45qpQROT1OXRW1SMlMPLJi3
nt09iun+jzuZvqR9zhU6ege7H6gyH92BHOurajUeAOhgMkxExI/zQl3KTzGnoOqd
AKJ5T/LPA9F4Tjlz/aURyHYO7sUvoS8FUwSN+VVaKYh+sFFe2C9pVgSk6kqTKoP5
Jk2w6cIt2xEig6bpIZiadxrx+CiuD6AJ1wZY1neKRHdAE+pcry81ORYOgwGtaGjr
qFQDstgJ/iyiM/tCY9loN77a9K8IuHka3ySJCscmXy2GC5TWSW4bPgY0JcT4nU8T
kwIDAQAB
-----END PUBLIC KEY-----
""".strip()

# Security's Private Key (MUST match the public key above)
# FIX: Use persistent key pair - not regenerated per approval
SECURITY_PRIVATE_KEY_PEM = """
-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDYY0HwTlEx3rOl
o556kGl7ddZwfgFQbvPm2vTOrPT4gEaEHVDc3qLlts4gUgDLjmqlBE5PU5dFbVIy
Uw8smLee3T2K6f6PO5m+pH3OFTp6B7sfqDIf3YEc66tqNR4A6GAyTETEj/NCXcpP
Maeg6p0AonlP8s8D0XhOOXP9pRHIdg7uxS+hLwVTBI35VVopiH6wUV7YL2lWBKTq
SpMqg/kmTbDpwi3bESKDpukhmJp3GvH4KK4PoAnXBljWd4pEd0AT6lyvLzU5Fg6D
Aa1oaOuoVAOy2An+LKIz+0Jj2Wg3vtr0rwi4eRrfJIkKxyZfLYYLlNZJbhs+BjQl
xPidTxOTAgMBAAECggEAC4Q83i1M5PqVVRuAM8W713ZOE26hY0aEdKTyoo1R/GfX
WPC2fQrcYJ16Gv5CTJMn2eCAyngIdQl8dnE1PYpjO3FK9Tm+8qCZbiwTBgTbN+Nx
ch3hjRCc7o0ccmqhTisP851bi5qdt8qGGfDqmwXhlUcQbdDec7WSUZd9NOK0L5b/
5qpQWHCZnPgB6L7EjJwJApJ/S4J44X5h7k0aXIfx6qhtSdfWhh1u4hUnfX8yEGfY
EnZiyDFYvacGyJjUzKZXDF0SUr9RUnXtdlJ8nC5q2likZ5O/70mmATHvkCK3wtT8
BVqZdhPXIPVJlcwekMg8Wdfk0H9oGzwbf8sarkOMAQKBgQDtIPivD9T9uUkApfKj
yK1A6eD78OgZv2rRfNn23UOxcfoky63Rfjj52B1riNVTKwSghgx9HHh72Ln69oxu
1pUmMvay0KUkvbuDEz+KECNxIgUgrNVbS0/fz74epMOLgSDr+xMmdResKLNUQ0xM
/eUSG7E3cWOAe7sb2+Uifxby8QKBgQDpm7pffCUI9AkjlRjt6QighQHdLZuKA0df
afzkZuqrVHKrqEWnqzubycXaLDxDzbVnAFCmfD747eABIbVHppte9vYbynSgyqzA
jktRPaCPBOCX2fZjUd2Lk82GPJHCeJ4Ehzb638Ma+/1ZiyvZm3/bH7lxmqrakKm4
S70DOohmwwKBgHPr2GaMUM0wVPXSKknTAo9nRisj2/MqVmfOpyc9h6gpVeXDBFgT
YnsRIWC+ZbrgnsRyg4xt7KBulIyRFpngoM0pwNwtj23kqtQrBrbRqOHXhbYxh6O3
r3Z0Mjb8yPNbzuJNvVDhkQ8CXphkxdoljGRL0ViPP9tBoXi/CMbSZj+hAoGBAKcb
yDF/2/pQn6z9fgzKM2qoWtH+SxJqEAdYCRjV6i7PRQw4XkN3wTdLGiZcmGukXoyk
9Ax0OpPVjfUhSM1NiD1himIM7GsNMJC5+XTPEejdA1B9Ebywlju/ajkJYPdtUxRI
KXNC2A2Yjv4cCS0sCEUWp5B1pJye+VmljDsgBu0DAoGBAKpOhM1vbKJaMH7IXcgm
R426EvYrroDmJhqM0vcMkDiEvR1Iq15nHP/IvX1uwirXu1yyHejZLi7S3HKiYpoa
TJvi6nnw/b6/PhQQU5BV4KOxbUQWJPpqdgf8k0ZZoHQTiJ930tUyrnU8ulCiy9Zn
/lwn6NbpcrKZS+YhSkqT2o5O
-----END PRIVATE KEY-----
""".strip()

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
            return redirect(url_for('login'))  # FIX: Must redirect on failure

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

# ==================== STUDENT DASHBOARD & REQUEST ====================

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

        # === HYBRID ENCRYPTION (for confidentiality) ===
        aes_key = os.urandom(32)
        sensitive_data = f"{visitor_name}|{visitor_phone}|{purpose}|{visit_date}"
        encrypted_data = encrypt_aes(sensitive_data, aes_key)  # Already returns base64 string
        encrypted_aes_key = rsa_encrypt_key(aes_key, SECURITY_PUBLIC_KEY_PEM)
        payload = encrypted_data  # FIX: No double encoding - encrypt_aes already returns base64

        requests_collection.add({
            # Plain fields - only for student's own dashboard view
            "visitor_name": visitor_name,
            "visitor_phone": visitor_phone,
            "purpose": purpose,
            "visit_date": visit_date,
            # Encrypted version - for Security/Warden
            "encrypted_payload": payload,
            "encrypted_aes_key": encrypted_aes_key,
            "stay_required": stay_required,
            "stay_duration_days": int(stay_duration) if stay_required else None,
            "submitted_by": session['user']['username'],
            "campus_status": "pending",
            "hostel_stay_status": None,
            "timestamp": datetime.now()
        })

        flash("Request submitted successfully!", "success")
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
        flash("Cannot delete request after Security has reviewed it.", "error")
        return redirect(url_for('student_dashboard'))
    
    requests_collection.document(request_id).delete()
    flash("Request deleted successfully.", "success")
    return redirect(url_for('student_dashboard'))

# ==================== SECURITY DASHBOARD ====================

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

    # FIX: Use persistent private key - not a new one each time
    approval_message = f"APPROVED|{request_id}|{session['user']['username']}|{datetime.now().isoformat()}"
    signature = create_signature(approval_message, SECURITY_PRIVATE_KEY_PEM)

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

# ==================== WARDEN DASHBOARD ====================

@app.route("/warden")
def warden_dashboard():
    if 'user' not in session or session['user']['role'] != "Warden":
        return render_template("access_denied.html")
    
    approved_requests = []
    for doc in requests_collection.where("campus_status", "==", "approved").stream():
        data = doc.to_dict()
        data["id"] = doc.id
        
        sig = data.get("digital_signature")
        msg = data.get("signature_message")
        data["signature_valid"] = bool(sig and msg and verify_signature(msg, sig, SECURITY_PUBLIC_KEY_PEM))
        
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
            flash("Room number and stay till date are required.", "error")
            return render_template("warden_approve_form.html", request=req_data)

        requests_collection.document(request_id).update({
            "hostel_stay_status": "approved",
            "room_number": room_number,
            "stay_till": stay_till,
            "warden_remarks": remarks,
            "approved_by_warden": session['user']['username'],
            "warden_approval_time": datetime.now()
        })
        flash("Hostel stay approved successfully!", "success")
        return redirect(url_for('warden_dashboard'))

    return render_template("warden_approve_form.html", request=req_data)

@app.route("/warden/reject_stay/<request_id>")
def warden_reject_stay(request_id):
    if 'user' not in session or session['user']['role'] != "Warden":
        return render_template("access_denied.html")
    
    requests_collection.document(request_id).update({
        "hostel_stay_status": "rejected",
        "warden_remarks": "Hostel stay denied by Warden",
        "rejected_by_warden": session['user']['username'],
        "warden_rejection_time": datetime.now()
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