import smtplib
from email.mime.text import MIMEText

EMAIL_SENDER = 'natasha.kaberia@strathmore.edu'
EMAIL_PASSWORD = 'zzxsuqtyiwjbaqdy'  # no spaces
EMAIL_RECEIVER = 'natasha.kaberia@strathmore.edu'

msg = MIMEText("Test successful! Your Wi-Fi monitor email alerts work.")
msg['Subject'] = ' Test Alert'
msg['From'] = EMAIL_SENDER
msg['To'] = EMAIL_RECEIVER

try:
    with smtplib.SMTP('smtp.gmail.com', 587) as server:
        server.starttls()
        server.login(EMAIL_SENDER, EMAIL_PASSWORD)
        server.send_message(msg)
    print("Email sent successfully.")
except Exception as e:
    print(" Error:", e)
