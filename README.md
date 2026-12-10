# Secure Email Authentication Gateway

## Project overview

This project is a small web-based tool for studying email authentication. It accepts raw email headers, reads the Authentication-Results field, displays SPF, DKIM and DMARC outcomes, and checks the related DNS TXT records for the domain in the From field.

The application is an analysis aid. It does not independently validate SPF or DKIM from headers alone. A complete SPF check needs the SMTP client IP and envelope sender. DKIM verification needs the complete original message, including its body. The tool therefore reports the receiving server's Authentication-Results values and separately checks whether DNS records are published.

## Requirements

- Python 3.10 or newer
- Internet access for DNS record checks
- OpenSSL (only needed to generate DKIM keys)
- A domain and mail provider that you control for live DNS and sending tests

## Run the web application on Windows

1. Extract the project folder.
2. Open the folder in VS Code.
3. Open Terminal -> New Terminal.
4. Create a virtual environment:

   `py -m venv venv`

5. Activate it:

   PowerShell:
   `.\venv\Scripts\Activate.ps1`

   Command Prompt:
   `venv\Scripts\activate`

6. Install packages:

   `python -m pip install -r requirements.txt`

7. Start the application:

   `python app.py`

8. Open `http://127.0.0.1:5000` in your browser.
9. Paste the sample header from `sample_header.txt` and select the DKIM selector `default`.

The sample uses `example.com`, a documentation domain. It demonstrates parsing only; it is not a real authenticated email and will not have real DNS records.

## SPF configuration

SPF is published as a TXT record at the sending domain. First identify every legitimate service that sends email for the domain. Do not copy an example IP or include mechanism without confirming it with your mail provider.

Example for a domain whose only authorized sender is the server at 192.0.2.10:

Host/name: `@`
Type: `TXT`
Value: `v=spf1 ip4:192.0.2.10 -all`

`192.0.2.10` is a documentation-only address and must be replaced. If a provider sends mail for you, use the exact SPF include value supplied by that provider. Maintain one SPF record per domain; merge authorized senders into the existing record rather than publishing multiple SPF records.

## DKIM key generation and DNS

Run:

`python generate_dkim_keys.py`

This creates:
- `keys/default.private` - private signing key; keep it secret and do not upload it.
- `keys/default.public` - public key.

Publish the public key as a TXT record:

Host/name: `default._domainkey`
Type: `TXT`
Value: `v=DKIM1; k=rsa; p=PUBLIC_KEY_CONTENT`

Replace `PUBLIC_KEY_CONTENT` with the Base64 public key content from the public key file, excluding the BEGIN/END lines and line breaks. DNS providers sometimes require the value to be entered as one continuous string.

The signing example in `sign_test_email.py` uses dkimpy and submits a signed message through an SMTP server you configure. It does not configure a mail server or bypass provider restrictions.

## DMARC configuration

Start with monitoring mode:

Host/name: `_dmarc`
Type: `TXT`
Value: `v=DMARC1; p=none; rua=mailto:dmarc-reports@your-domain.example; adkim=r; aspf=r`

Replace the report address and domain with addresses you control. Make sure the report mailbox exists and can receive reports. Monitor aggregate reports and confirm that all legitimate sending services pass SPF or DKIM with alignment to the visible From domain.

After validating all legitimate senders, move gradually to enforcement, for example:

`v=DMARC1; p=quarantine; pct=25; rua=mailto:dmarc-reports@your-domain.example; adkim=r; aspf=r`

Then increase the percentage and, when ready, consider `p=reject`. Do not enforce until legitimate senders are identified and aligned. `p=none` is monitoring only; it does not request quarantine or rejection.

## Sending a signed test email

Configure environment variables for an SMTP account and a domain you control. Do not put passwords in source code or commit them to Git.

PowerShell example:

`$env:SMTP_HOST="smtp.your-provider.example"`
`$env:SMTP_PORT="587"`
`$env:SMTP_USER="your-mailbox"`
`$env:SMTP_PASSWORD="your-app-password"`
`$env:FROM_EMAIL="sender@your-domain.example"`
`$env:TO_EMAIL="your-test-recipient@example.net"`
`$env:DKIM_DOMAIN="your-domain.example"`
`$env:DKIM_SELECTOR="default"`

Then run:

`python sign_test_email.py`

Use your provider's documented SMTP hostname and an app password if required. Check the received message's original headers and look for the receiving system's Authentication-Results field.

## Verification

- Check SPF: `nslookup -type=TXT your-domain.example`
- Check DKIM: `nslookup -type=TXT default._domainkey.your-domain.example`
- Check DMARC: `nslookup -type=TXT _dmarc.your-domain.example`
- Send a test message and inspect its original/raw headers.
- Confirm SPF, DKIM and DMARC results in Authentication-Results.
- Confirm DMARC alignment: at least one passing SPF or DKIM identity must align with the visible From domain.

## Run tests

`python -m unittest discover -s tests`

## Security notes

- Never share or publish the DKIM private key.
- Do not commit SMTP passwords or private keys to GitHub.
- Use a test domain or a domain for which you have explicit administrative permission.
- Keep the Flask development server bound to localhost. Do not expose it directly to the public internet.
- The application limits header input size and escapes displayed values through the template engine.
