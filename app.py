from flask import Flask, render_template, request
from email.parser import HeaderParser
from email.policy import default
import dns.resolver
import re

app = Flask(__name__)

def get_header_value(message, name):
    value = message.get(name)
    return str(value).strip() if value else ""

def get_domain(address):
    match = re.search(r'@([A-Za-z0-9.-]+)', address or "")
    return match.group(1).lower().rstrip(".") if match else ""

def parse_authentication_results(value):
    results = {"spf": [], "dkim": [], "dmarc": []}
    if not value:
        return results

    # Authentication-Results can contain several method=result entries.
    pattern = re.compile(r'(?i)\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z][a-zA-Z0-9_-]*)')
    for method, result in pattern.findall(value):
        results[method.lower()].append(result.lower())
    return results

def dns_txt_records(name):
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=4)
        records = []
        for answer in answers:
            records.append(b"".join(answer.strings).decode("utf-8", errors="replace"))
        return records, None
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], "No TXT record found."
    except Exception as exc:
        return [], f"DNS lookup unavailable: {type(exc).__name__}"

def check_dns(domain, selector):
    result = {"spf": [], "dkim": [], "dmarc": [], "dkim_name": ""}
    if not domain:
        return result

    result["spf"], _ = dns_txt_records(domain)
    result["spf"] = [record for record in result["spf"] if record.lower().startswith("v=spf1")]

    result["dmarc"], _ = dns_txt_records(f"_dmarc.{domain}")
    result["dmarc"] = [record for record in result["dmarc"] if record.lower().startswith("v=dmarc1")]

    if selector and re.fullmatch(r"[A-Za-z0-9_-]{1,63}", selector):
        result["dkim_name"] = f"{selector}._domainkey.{domain}"
        result["dkim"], _ = dns_txt_records(result["dkim_name"])
        result["dkim"] = [record for record in result["dkim"] if "p=" in record.lower()]
    return result

def status_label(values):
    if not values:
        return "Not found in Authentication-Results"
    if "pass" in values:
        return "PASS"
    if "fail" in values or "permerror" in values or "temperror" in values:
        return ", ".join(sorted(set(values))).upper()
    return ", ".join(sorted(set(values))).upper()

@app.route("/", methods=["GET", "POST"])
def index():
    report = None
    raw_header = ""
    selector = "default"
    error = None

    if request.method == "POST":
        raw_header = request.form.get("raw_header", "").strip()
        selector = request.form.get("selector", "default").strip() or "default"

        if not raw_header:
            error = "Paste an email header before checking."
        elif len(raw_header) > 100000:
            error = "Header is too large. Maximum size is 100 KB."
        else:
            try:
                message = HeaderParser(policy=default).parsestr(raw_header)
                from_header = get_header_value(message, "From")
                auth_header = get_header_value(message, "Authentication-Results")
                dkim_header = get_header_value(message, "DKIM-Signature")
                from_domain = get_domain(from_header)
                auth = parse_authentication_results(auth_header)
                dns_records = check_dns(from_domain, selector)

                report = {
                    "from_header": from_header or "Not found",
                    "from_domain": from_domain or "Could not determine",
                    "message_id": get_header_value(message, "Message-ID") or "Not found",
                    "authentication_results": auth_header or "Not found",
                    "dkim_signature": dkim_header or "Not found",
                    "spf_status": status_label(auth["spf"]),
                    "dkim_status": status_label(auth["dkim"]),
                    "dmarc_status": status_label(auth["dmarc"]),
                    "dns": dns_records,
                    "notes": [
                        "These PASS/FAIL values are read from the receiver's Authentication-Results header. This tool does not independently authenticate the message.",
                        "A real SPF check needs the SMTP client IP and envelope MAIL FROM identity.",
                        "A real DKIM signature verification needs the complete original message, including its body.",
                        "DMARC passes when at least one authenticated SPF or DKIM identity aligns with the visible From domain."
                    ]
                }
            except Exception:
                error = "The header could not be parsed. Check that it is in standard email-header format."

    return render_template("index.html", report=report, raw_header=raw_header,
                           selector=selector, error=error)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
