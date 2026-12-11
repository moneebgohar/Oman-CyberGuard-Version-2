
import os
import re
import ssl
import socket
import smtplib
import ipaddress
import argparse
from datetime import datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlparse

import pandas as pd
import requests
import streamlit as st
from sqlalchemy import (
    create_engine, MetaData, Table, Column, Integer, String,
    Text, DateTime, Boolean, select, text
)

# ============================================================
# OMAN CYBERGUARD V2
# Dashboard + Automatic Monitoring Worker
# ============================================================

APP_NAME = "Oman CyberGuard"
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///oman_cyberguard.db")
REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "10"))
ALERT_SCORE_THRESHOLD = int(os.getenv("ALERT_SCORE_THRESHOLD", "60"))

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    future=True
)

metadata = MetaData()

websites = Table(
    "websites",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("name", String(200)),
    Column("url", String(1000), nullable=False, unique=True),
    Column("enabled", Boolean, default=True, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

checks = Table(
    "checks",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("website_id", Integer, nullable=False),
    Column("checked_at", DateTime(timezone=True), nullable=False),
    Column("reachable", Boolean, nullable=False),
    Column("https", Boolean, nullable=False),
    Column("ssl_days_remaining", Integer),
    Column("security_score", Integer, nullable=False),
    Column("http_status", Integer),
    Column("details", Text),
)

incidents = Table(
    "incidents",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("reporter", String(200)),
    Column("category", String(200), nullable=False),
    Column("severity", String(50), nullable=False),
    Column("description", Text, nullable=False),
    Column("status", String(50), nullable=False),
    Column("resolution", Text),
    Column("dedupe_key", String(1000), unique=True),
)

quiz_results = Table(
    "quiz_results",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("participant", String(200)),
    Column("score", Integer, nullable=False),
    Column("total", Integer, nullable=False),
    Column("completed_at", DateTime(timezone=True), nullable=False),
)

metadata.create_all(engine)


# ============================================================
# DATABASE HELPERS
# ============================================================

def now_utc():
    return datetime.now(timezone.utc)


def read_data(sql, params=None):
    with engine.connect() as conn:
        return pd.read_sql_query(
            text(sql),
            conn,
            params=params or {}
        )


def run_sql(sql, params=None):
    with engine.begin() as conn:
        result = conn.execute(text(sql), params or {})
        return result


def add_incident(category, severity, description, reporter="Automatic Monitor",
                 dedupe_key=None):
    # Avoid repeatedly creating the same unresolved automatic incident.
    if dedupe_key:
        existing = read_data(
            """
            SELECT id FROM incidents
            WHERE dedupe_key = :key
              AND status NOT IN ('Resolved', 'Closed')
            LIMIT 1
            """,
            {"key": dedupe_key},
        )
        if not existing.empty:
            return False

    run_sql(
        """
        INSERT INTO incidents
        (created_at, reporter, category, severity, description, status, dedupe_key)
        VALUES (:created, :reporter, :category, :severity, :description, 'Open', :key)
        """,
        {
            "created": now_utc(),
            "reporter": reporter,
            "category": category,
            "severity": severity,
            "description": description,
            "key": dedupe_key,
        },
    )
    return True


# ============================================================
# EMAIL ALERTS
# Configure SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD,
# ALERT_FROM and ALERT_TO as environment variables.
# ============================================================

def send_email_alert(subject, body):
    host = os.getenv("SMTP_HOST")
    user = os.getenv("SMTP_USER")
    password = os.getenv("SMTP_PASSWORD")
    sender = os.getenv("ALERT_FROM", user or "")
    recipient = os.getenv("ALERT_TO")

    if not all([host, user, password, sender, recipient]):
        return False, "Email settings are not configured."

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = recipient
    message.set_content(body)

    port = int(os.getenv("SMTP_PORT", "587"))

    try:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            smtp.starttls(context=ssl.create_default_context())
            smtp.login(user, password)
            smtp.send_message(message)
        return True, "Email sent."
    except Exception as exc:
        return False, str(exc)


def alert_administrator(subject, body):
    return send_email_alert(subject, body)


# ============================================================
# SAFE WEBSITE VALIDATION
# Only public HTTP/HTTPS websites and standard ports are allowed.
# Redirects are disabled to reduce SSRF risks.
# ============================================================

def validate_public_url(raw_url):
    url = (raw_url or "").strip()

    if not url:
        raise ValueError("Please enter a website URL.")

    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are allowed.")

    if not parsed.hostname:
        raise ValueError("Invalid website address.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded usernames or passwords are not allowed.")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid port number.")

    if port not in (None, 80, 443):
        raise ValueError("Only standard ports 80 and 443 are allowed.")

    try:
        records = socket.getaddrinfo(
            parsed.hostname,
            port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )
        addresses = {record[4][0] for record in records}

        if not addresses:
            raise ValueError("The domain could not be resolved.")

        for address in addresses:
            ip = ipaddress.ip_address(address)
            if not ip.is_global:
                raise ValueError(
                    "Private, local, and reserved IP addresses are not permitted."
                )

    except socket.gaierror:
        raise ValueError("The domain could not be resolved.")

    return url, parsed


# ============================================================
# SSL CERTIFICATE CHECK
# ============================================================

def get_ssl_days_remaining(hostname, port=443):
    context = ssl.create_default_context()

    with socket.create_connection(
        (hostname, port),
        timeout=REQUEST_TIMEOUT
    ) as raw_socket:
        with context.wrap_socket(
            raw_socket,
            server_hostname=hostname
        ) as secure_socket:
            certificate = secure_socket.getpeercert()

    expiry = certificate.get("notAfter")

    if not expiry:
        return None

    expiry_date = datetime.strptime(
        expiry,
        "%b %d %H:%M:%S %Y %Z"
    ).replace(tzinfo=timezone.utc)

    return (expiry_date - now_utc()).days


# ============================================================
# WEBSITE SECURITY CHECK
# ============================================================

def inspect_website(raw_url):
    url, parsed = validate_public_url(raw_url)
    hostname = parsed.hostname
    https_enabled = parsed.scheme == "https"

    ssl_days = None

    if https_enabled:
        try:
            ssl_days = get_ssl_days_remaining(hostname)
        except Exception as exc:
            raise RuntimeError(f"SSL certificate check failed: {exc}")

    try:
        response = requests.get(
            url,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
            verify=True,
            headers={
                "User-Agent": "OmanCyberGuard/2.0 Security Monitor"
            }
        )
    except requests.exceptions.SSLError:
        raise RuntimeError("The website TLS certificate could not be verified.")
    except requests.exceptions.RequestException as exc:
        raise RuntimeError(f"Website connection failed: {exc}")

    headers = {k.lower(): v for k, v in response.headers.items()}

    checks_map = {
        "HTTPS enabled": https_enabled,
        "Content-Security-Policy": "content-security-policy" in headers,
        "Strict-Transport-Security": (
            "strict-transport-security" in headers if https_enabled else False
        ),
        "X-Content-Type-Options": "x-content-type-options" in headers,
        "X-Frame-Options or CSP": (
            "x-frame-options" in headers
            or "content-security-policy" in headers
        ),
        "Referrer-Policy": "referrer-policy" in headers,
    }

    score = round(
        100 * sum(checks_map.values()) / len(checks_map)
    )

    return {
        "url": url,
        "hostname": hostname,
        "reachable": response.status_code < 500,
        "https": https_enabled,
        "ssl_days": ssl_days,
        "status": response.status_code,
        "score": score,
        "checks": checks_map,
    }


# ============================================================
# AUTOMATIC MONITORING WORKER
# Run with: python app.py --monitor-once
# ============================================================

def monitor_all_websites():
    data = read_data(
        """
        SELECT id, name, url
        FROM websites
        WHERE enabled = TRUE
        ORDER BY id
        """
    )

    print(f"Monitoring started: {now_utc().isoformat()}")
    print(f"Websites registered: {len(data)}")

    for _, site in data.iterrows():
        site_id = int(site["id"])
        name = site["name"] or site["url"]
        url = site["url"]

        print(f"Checking {name}: {url}")

        try:
            result = inspect_website(url)

            details = "\n".join(
                f"{key}: {'PASS' if value else 'WARNING'}"
                for key, value in result["checks"].items()
            )

            run_sql(
                """
                INSERT INTO checks
                (website_id, checked_at, reachable, https, ssl_days_remaining,
                 security_score, http_status, details)
                VALUES
                (:website_id, :checked_at, :reachable, :https, :ssl_days,
                 :score, :status, :details)
                """,
                {
                    "website_id": site_id,
                    "checked_at": now_utc(),
                    "reachable": result["reachable"],
                    "https": result["https"],
                    "ssl_days": result["ssl_days"],
                    "score": result["score"],
                    "status": result["status"],
                    "details": details,
                },
            )

            problems = []

            if not result["reachable"]:
                problems.append("Website returned a server error.")

            if not result["https"]:
                problems.append("HTTPS is not enabled.")

            if result["ssl_days"] is not None and result["ssl_days"] <= 14:
                problems.append(
                    f"SSL certificate expires in {result['ssl_days']} days."
                )

            if result["score"] < ALERT_SCORE_THRESHOLD:
                problems.append(
                    f"Security score is below {ALERT_SCORE_THRESHOLD}/100."
                )

            if problems:
                description = (
                    f"Automatic monitoring detected an issue for {url}.\n"
                    + "\n".join(problems)
                    + f"\nSecurity score: {result['score']}/100"
                )

                severity = (
                    "Critical"
                    if not result["reachable"]
                    else "High"
                    if result["ssl_days"] is not None and result["ssl_days"] <= 7
                    else "Medium"
                )

                for problem in problems:
                    key = f"website:{site_id}:{problem}"

                    created = add_incident(
                        category="Automatic Website Monitoring",
                        severity=severity,
                        description=description,
                        dedupe_key=key,
                    )

                    if created:
                        alert_administrator(
                            f"Oman CyberGuard Alert: {name}",
                            description
                        )

            print(
                f"Completed: score={result['score']}, "
                f"status={result['status']}"
            )

        except Exception as exc:
            description = f"Unable to check {url}. Error: {exc}"

            run_sql(
                """
                INSERT INTO checks
                (website_id, checked_at, reachable, https,
                 ssl_days_remaining, security_score, http_status, details)
                VALUES
                (:website_id, :checked_at, FALSE, FALSE, NULL, 0, NULL, :details)
                """,
                {
                    "website_id": site_id,
                    "checked_at": now_utc(),
                    "details": description,
                },
            )

            created = add_incident(
                category="Website Availability",
                severity="High",
                description=description,
                dedupe_key=f"website:{site_id}:connection-failure",
            )

            if created:
                alert_administrator(
                    f"Oman CyberGuard: Website Check Failed - {name}",
                    description
                )

            print(description)

    print("Monitoring completed.")


# ============================================================
# PHISHING DETECTION
# Heuristic screening, not a definitive verdict.
# ============================================================

SUSPICIOUS_WORDS = [
    "verify your account",
    "account suspended",
    "urgent action",
    "confirm your password",
    "bank details",
    "payment failed",
    "unusual activity",
    "click here",
    "one-time password",
    "limited time",
    "gift card",
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd",
    "cutt.ly", "ow.ly", "rb.gy"
}


def phishing_scan(content):
    content = (content or "").strip().lower()

    score = 0
    reasons = []

    if not content:
        return 0, "No content", ["Enter a message or URL."]

    if "http://" in content:
        score += 1
        reasons.append("Unencrypted HTTP link detected.")

    if len(re.findall(r"https?://|www\.", content)) > 1:
        score += 1
        reasons.append("Multiple links detected.")

    for shortener in SHORTENERS:
        if shortener in content:
            score += 2
            reasons.append("URL shortener detected.")
            break

    if re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", content):
        score += 2
        reasons.append("Link uses an IP address.")

    for word in SUSPICIOUS_WORDS:
        if word in content:
            score += 1
            reasons.append(f"Suspicious wording: {word}")

    if re.search(r"\b(password|otp|bank details|credit card)\b", content):
        score += 1
        reasons.append("Sensitive information may be requested.")

    if score >= 4:
        verdict = "High risk"
    elif score >= 2:
        verdict = "Potential risk"
    else:
        verdict = "Lower risk"

    if not reasons:
        reasons.append("No common warning signs were found.")

    return score, verdict, reasons


# ============================================================
# STREAMLIT DASHBOARD
# ============================================================

def dashboard():
    st.title("🛡️ Oman CyberGuard")
    st.caption("Automated Cybersecurity Monitoring and Awareness Platform")

    try:
        incident_df = read_data("SELECT * FROM incidents ORDER BY id DESC")
        website_df = read_data("SELECT * FROM websites ORDER BY id DESC")
        check_df = read_data("SELECT * FROM checks ORDER BY id DESC")
        quiz_df = read_data("SELECT * FROM quiz_results ORDER BY id DESC")
    except Exception as exc:
        st.error(f"Database error: {exc}")
        return

    open_count = (
        len(incident_df[~incident_df["status"].isin(["Resolved", "Closed"])])
        if not incident_df.empty else 0
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Registered websites", len(website_df))
    c2.metric("Security checks", len(check_df))
    c3.metric("Open incidents", open_count)
    c4.metric("Training attempts", len(quiz_df))

    st.subheader("Latest monitoring results")

    if check_df.empty:
        st.info("No checks have been performed yet.")
    else:
        display = check_df.head(20).copy()
        st.dataframe(display, use_container_width=True, hide_index=True)

    st.subheader("Recent security incidents")

    if incident_df.empty:
        st.success("No incidents have been recorded.")
    else:
        st.dataframe(
            incident_df.head(10),
            use_container_width=True,
            hide_index=True
        )


def website_management():
    st.header("Website Security Monitoring")

    with st.form("add_website"):
        name = st.text_input("Website or business name")
        url = st.text_input("Website URL", placeholder="https://example.com")
        submitted = st.form_submit_button("Register website")

    if submitted:
        try:
            normalized, _ = validate_public_url(url)

            run_sql(
                """
                INSERT INTO websites (name, url, enabled, created_at)
                VALUES (:name, :url, TRUE, :created)
                """,
                {
                    "name": name.strip() or normalized,
                    "url": normalized,
                    "created": now_utc(),
                },
            )
            st.success("Website registered.")
        except Exception as exc:
            st.error(f"Could not register website: {exc}")

    data = read_data("SELECT * FROM websites ORDER BY id DESC")

    if not data.empty:
        st.subheader("Registered websites")
        st.dataframe(data, use_container_width=True, hide_index=True)

        selected_id = st.selectbox(
            "Select website to remove",
            data["id"].tolist()
        )

        if st.button("Remove selected website"):
            run_sql(
                "DELETE FROM websites WHERE id = :id",
                {"id": int(selected_id)}
            )
            st.success("Website removed.")
            st.rerun()

    st.info(
        "Automatic checks run through the separate scheduled worker. "
        "See the deployment instructions for GitHub Actions."
    )


def phishing_page():
    st.header("Phishing Detection")

    message = st.text_area(
        "Paste a suspicious email, SMS, or URL",
        height=180
    )

    if st.button("Analyze message", type="primary"):
        score, verdict, reasons = phishing_scan(message)

        if verdict == "High risk":
            st.error(f"{verdict} — indicator score: {score}")
        elif verdict == "Potential risk":
            st.warning(f"{verdict} — indicator score: {score}")
        else:
            st.success(f"{verdict} — indicator score: {score}")

        st.markdown("**Detected indicators**")
        for reason in reasons:
            st.write(f"- {reason}")

        st.caption(
            "This is heuristic screening. It cannot guarantee that a message "
            "is safe or malicious."
        )


def manual_website_check():
    st.header("Manual Website Security Check")

    url = st.text_input("Website URL", placeholder="https://example.com")

    if st.button("Check website", type="primary"):
        try:
            result = inspect_website(url)

            st.metric("Security score", f"{result['score']}/100")
            st.metric("HTTP status", result["status"])
            st.metric(
                "SSL days remaining",
                result["ssl_days"] if result["ssl_days"] is not None else "N/A"
            )

            for label, passed in result["checks"].items():
                st.write(f"{'✅' if passed else '⚠️'} {label}")

        except Exception as exc:
            st.error(str(exc))


def incident_management():
    st.header("Incident Management")

    with st.form("new_incident"):
        reporter = st.text_input("Reporter name or department")
        category = st.selectbox(
            "Category",
            [
                "Phishing",
                "Malware",
                "Account Compromise",
                "Data Exposure",
                "Website Security",
                "Lost Device",
                "Other",
            ],
        )
        severity = st.selectbox(
            "Severity",
            ["Low", "Medium", "High", "Critical"]
        )
        description = st.text_area("Incident description")
        submit = st.form_submit_button("Submit incident")

    if submit:
        if not description.strip():
            st.error("Please enter an incident description.")
        else:
            add_incident(
                category,
                severity,
                description.strip(),
                reporter=reporter.strip() or "User"
            )
            st.success("Incident submitted.")

    data = read_data("SELECT * FROM incidents ORDER BY id DESC")

    if data.empty:
        st.info("No incidents available.")
        return

    st.subheader("Incident records")
    st.dataframe(data, use_container_width=True, hide_index=True)

    incident_id = st.selectbox("Incident ID", data["id"].tolist())
    selected = data[data["id"] == incident_id].iloc[0]

    with st.form("update_incident"):
        status_options = ["Open", "Under Review", "Resolved", "Closed"]
        current_status = (
            selected["status"]
            if selected["status"] in status_options
            else "Open"
        )
        status = st.selectbox(
            "Update status",
            status_options,
            index=status_options.index(current_status)
        )
        resolution = st.text_area(
            "Resolution notes",
            value=selected["resolution"] or ""
        )
        update = st.form_submit_button("Save changes")

    if update:
        run_sql(
            """
            UPDATE incidents
            SET status = :status, resolution = :resolution
            WHERE id = :id
            """,
            {
                "status": status,
                "resolution": resolution,
                "id": int(incident_id),
            },
        )
        st.success("Incident updated.")
        st.rerun()


def awareness_training():
    st.header("Cybersecurity Awareness Training")

    questions = [
        (
            "What should you do if an unexpected email asks for your password?",
            [
                "Send the password",
                "Do not share it and report the email",
                "Forward it to friends",
            ],
            "Do not share it and report the email",
        ),
        (
            "Which password is generally stronger?",
            [
                "12345678",
                "Company2026",
                "A long, unique passphrase",
            ],
            "A long, unique passphrase",
        ),
        (
            "What should you do before opening an unexpected attachment?",
            [
                "Open it immediately",
                "Verify the sender and expected content",
                "Disable antivirus",
            ],
            "Verify the sender and expected content",
        ),
        (
            "Why are software updates important?",
            [
                "They only change icons",
                "They can fix security weaknesses",
                "They remove the need for backups",
            ],
            "They can fix security weaknesses",
        ),
        (
            "What is safer when using public Wi-Fi?",
            [
                "Use trusted secure connections",
                "Share files with everyone",
                "Disable device security",
            ],
            "Use trusted secure connections",
        ),
    ]

    participant = st.text_input("Participant name (optional)")

    with st.form("quiz_form"):
        answers = []

        for i, (question, options, correct) in enumerate(questions):
            st.markdown(f"**{i + 1}. {question}**")
            answer = st.radio(
                "Select answer",
                options,
                key=f"training_{i}",
                index=None,
                label_visibility="collapsed",
            )
            answers.append(answer)

        submit = st.form_submit_button("Submit quiz")

    if submit:
        if any(answer is None for answer in answers):
            st.warning("Please answer all questions.")
        else:
            score = sum(
                answer == question[2]
                for answer, question in zip(answers, questions)
            )

            run_sql(
                """
                INSERT INTO quiz_results
                (participant, score, total, completed_at)
                VALUES (:participant, :score, :total, :completed)
                """,
                {
                    "participant": participant.strip(),
                    "score": score,
                    "total": len(questions),
                    "completed": now_utc(),
                },
            )

            st.success(f"Your score: {score}/{len(questions)}")


def reports_page():
    st.header("Security Reports")

    checks_df = read_data("SELECT * FROM checks ORDER BY id DESC")
    incidents_df = read_data("SELECT * FROM incidents ORDER BY id DESC")

    st.subheader("Monitoring history")
    if checks_df.empty:
        st.info("No monitoring data available.")
    else:
        st.dataframe(checks_df, use_container_width=True, hide_index=True)
        st.download_button(
            "Download monitoring CSV",
            checks_df.to_csv(index=False).encode("utf-8"),
            file_name="oman_cyberguard_monitoring.csv",
            mime="text/csv",
        )

    st.subheader("Incident report")
    if incidents_df.empty:
        st.info("No incident data available.")
    else:
        st.dataframe(incidents_df, use_container_width=True, hide_index=True)
        st.download_button(
            "Download incidents CSV",
            incidents_df.to_csv(index=False).encode("utf-8"),
            file_name="oman_cyberguard_incidents.csv",
            mime="text/csv",
        )


def settings_page():
    st.header("System Settings")

    st.write("Database type:", engine.dialect.name)
    st.write("Automatic alert threshold:", ALERT_SCORE_THRESHOLD)
    st.write("Website request timeout:", REQUEST_TIMEOUT, "seconds")

    email_configured = all(
        os.getenv(key)
        for key in [
            "SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD",
            "ALERT_FROM", "ALERT_TO"
        ]
    )

    st.write(
        "Email alerts:",
        "Configured" if email_configured else "Not configured"
    )

    if st.button("Send test email"):
        success, message = send_email_alert(
            "Oman CyberGuard Test",
            "This is a test alert from Oman CyberGuard."
        )

        if success:
            st.success(message)
        else:
            st.error(message)

    st.warning(
        "This application is an MVP. It does not replace an enterprise "
        "SIEM, endpoint detection platform, penetration test, or managed "
        "security operations service."
    )


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

def run_dashboard():
    st.set_page_config(
        page_title=APP_NAME,
        page_icon="🛡️",
        layout="wide"
    )

    st.sidebar.title("🛡️ Oman CyberGuard")

    page = st.sidebar.radio(
        "Main Menu",
        [
            "Dashboard",
            "Website Management",
            "Website Security Check",
            "Phishing Detection",
            "Incident Management",
            "Awareness Training",
            "Security Reports",
            "Settings",
        ],
    )

    if page == "Dashboard":
        dashboard()
    elif page == "Website Management":
        website_management()
    elif page == "Website Security Check":
        manual_website_check()
    elif page == "Phishing Detection":
        phishing_page()
    elif page == "Incident Management":
        incident_management()
    elif page == "Awareness Training":
        awareness_training()
    elif page == "Security Reports":
        reports_page()
    elif page == "Settings":
        settings_page()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--monitor-once",
        action="store_true",
        help="Run one automatic monitoring cycle and exit."
    )
    args, _ = parser.parse_known_args()

    if args.monitor_once:
        monitor_all_websites()
    else:
        run_dashboard()
