from email.message import EmailMessage
from pathlib import Path
import dkim
import smtplib
import os

# Set these environment variables before running:
# SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, FROM_EMAIL, TO_EMAIL, DKIM_DOMAIN
# Use a mailbox and domain you own or are authorized to test.

selector = os.getenv("DKIM_SELECTOR", "default")
domain = os.environ["DKIM_DOMAIN"].encode()
from_email = os.environ["FROM_EMAIL"]
to_email = os.environ["TO_EMAIL"]
private_key = Path("keys") / f"{selector}.private"

if not private_key.exists():
    raise SystemExit("Generate the DKIM key first using: python generate_dkim_keys.py")

message = EmailMessage()
message["From"] = from_email
message["To"] = to_email
message["Subject"] = "Email authentication test"
message.set_content("This is a test message for SPF, DKIM and DMARC validation.")

raw_message = message.as_bytes()
signature = dkim.sign(
    raw_message,
    selector.encode(),
    domain,
    private_key.read_bytes(),
    include_headers=[b"from", b"to", b"subject"]
)
signed_message = signature + raw_message

with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.getenv("SMTP_PORT", "587"))) as server:
    server.starttls()
    server.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
    server.sendmail(from_email, [to_email], signed_message)

print("Signed test email submitted to the configured SMTP server.")
