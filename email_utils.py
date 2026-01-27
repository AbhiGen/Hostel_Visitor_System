import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import secrets
import string
from tenacity import retry, stop_after_attempt, wait_fixed, retry_if_exception_type

def generate_otp(length=6):
    return ''.join(secrets.choice(string.digits) for _ in range(length))

@retry(
    stop=stop_after_attempt(4),          # Try 4 times
    wait=wait_fixed(5),                   # Wait 5 seconds between retries
    retry=retry_if_exception_type(Exception),  # Retry on any error
    reraise=True                          # Raise final error if all retries fail
)
def send_otp_email(to_email, otp):
    sender_email = "abhiramamrita@gmail.com"
    app_password = "rxmgkhvboqvymevt"  # Your app password (looks correct)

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
        <small style="color: #666;">Automated message - do not reply.</small>
      </body>
    </html>
    """

    msg = MIMEMultipart("alternative")
    msg["From"] = sender_email
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "html"))

    try:
        server = smtplib.SMTP("smtp.gmail.com", 587, timeout=30)  # Add timeout
        server.ehlo()
        server.starttls()
        server.ehlo()
        server.login(sender_email, app_password)
        server.sendmail(sender_email, to_email, msg.as_string())
        server.quit()
        
        print("OTP Email sent successfully!")
        return True
    except Exception as e:
        print(f"Email send failed (will retry): {e}")
        raise  # Raise to trigger retry
