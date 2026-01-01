import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import secrets
import string

def generate_otp(length=6):
    return ''.join(secrets.choice(string.digits) for _ in range(length))

def send_otp_email(to_email, otp):
    # === UPDATE THESE TWO LINES ===
    sender_email = "abhiramamrita@gmail.com"           # Your Gmail
    app_password = "rxmgkhvboqvymevt"    # ← PUT YOUR APP PASSWORD HERE (no spaces!)

    subject = "Your Hostel Visitor System OTP"
    body = f"""
    <html>
      <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
        <h2 style="color: #1e40af;">Hostel Visitor Entry System</h2>
        <p>Your One-Time Password (OTP) for login is:</p>
        <h1 style="font-size: 36px; letter-spacing: 8px; color: #1e40af; text-align: center;">
          <strong>{otp}</strong>
        </h1>
        <p>This OTP is valid for <strong>5 minutes</strong>.</p>
        <p>If you didn't request this, please ignore this email.</p>
        <hr>
        <small style="color: #666;">This is an automated message. Please do not reply.</small>
      </body>
    </html>
    """

    msg = MIMEMultipart("alternative")
    msg["From"] = sender_email
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "html"))

    try:
        # Using port 587 + STARTTLS (more reliable on Windows)
        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.ehlo()          # Identify ourselves
        server.starttls()      # Upgrade to secure connection
        server.ehlo()          # Re-identify after TLS
        server.login(sender_email, app_password)
        server.sendmail(sender_email, to_email, msg.as_string())
        server.quit()
        
        print("OTP Email sent successfully!")
        return True
    except Exception as e:
        print(f"Email send failed: {e}")
        return False