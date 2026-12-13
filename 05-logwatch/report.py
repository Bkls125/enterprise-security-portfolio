"""Build a self-contained HTML report. Escape all text from input records."""
from html import escape
from pathlib import Path
from string import Template

GUIDE = {
    "Success after failures": "Confirm the sign-in with the account owner and review activity after the login.",
    "Multiple accounts": "Check whether this address belongs to a shared gateway or a service with stale credentials.",
    "Repeated failures": "Review the account and source device for password changes or scheduled retries.",
}


def render(data):
    rows = []
    for item in data["alerts"]:
        priority = item["priority"]
        users = escape(", ".join(item["users"]))
        rule = item["rule"]
        records = ", ".join(map(str, item["rows"]))
        rows.append(f"""
        <details data-level="{priority}">
          <summary><span class="{priority}">{priority}</span>
          <strong>{rule}</strong><code>{escape(item['ip'])}</code>
          <span>{users}</span><time>{item['end'][11:19]}</time></summary>
          <section>{GUIDE[rule]}<br>
          <b>Evidence</b> · {item['start']} to {item['end']}<br>
          <b>Input records</b> · {records}</section>
        </details>""")
    skipped = ", ".join(f"{v} {k}" for k, v in data["skipped"].items())
    watched = ""
    if data["watch_enabled"]:
        if not data["watched_activity"]:
            watched = "<p>No activity matched the watchlist in this export.</p>"
        else:
            detail_rows = []
            for row in data["watched_activity"]:
                values = (row["utc"], row["account"], row["activity"], row["logon_type"],
                          row["computer"], row["ip"])
                detail_rows.append("<tr>" + "".join(
                    f"<td>{escape(str(value or '—'))}</td>" for value in values
                ) + "</tr>")
            watched = (
                '<p>Recent matches from the account watchlist. The full timeline is in activity.csv.</p>'
                '<div class="table-wrap"><table><thead><tr><th>Time (UTC)</th><th>Account</th>'
                '<th>Event</th><th>Logon type</th><th>Computer</th><th>Source IP</th></tr></thead>'
                f'<tbody>{"".join(detail_rows)}</tbody></table></div>'
            )
        watched = f'<section class="watch"><h2>Watched account activity</h2>{watched}</section>'
    template = Template(Path(__file__).with_name("template.html").read_text(encoding="utf-8"))
    return template.substitute(
        **{k: escape(str(v)) for k, v in data.items()},
        label="Synthetic lab" if data["synthetic"] else "Local export",
        total=len(rows), high=sum(a["priority"] == "High" for a in data["alerts"]),
        quality=skipped or "No unusable records", rows="".join(rows), watchdog=watched)
