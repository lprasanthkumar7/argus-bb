"""
ARGUS Skill Map — Maps vulnerability classes to skill files
"""

SKILL_MAP = {
    # Hunt skills
    "xss": "skills/hunt/xss.md",
    "cross-site scripting": "skills/hunt/xss.md",
    "sqli": "skills/hunt/sqli.md",
    "sql injection": "skills/hunt/sqli.md",
    "ssrf": "skills/hunt/ssrf.md",
    "server-side request forgery": "skills/hunt/ssrf.md",
    "idor": "skills/hunt/idor.md",
    "broken object level authorization": "skills/hunt/idor.md",
    "bola": "skills/hunt/idor.md",
    "rce": "skills/hunt/rce.md",
    "remote code execution": "skills/hunt/rce.md",
    "command injection": "skills/hunt/rce.md",
    "xxe": "skills/hunt/xxe.md",
    "xml external entity": "skills/hunt/xxe.md",
    "ssti": "skills/hunt/ssti.md",
    "server-side template injection": "skills/hunt/ssti.md",
    "lfi": "skills/hunt/lfi.md",
    "local file inclusion": "skills/hunt/lfi.md",
    "path traversal": "skills/hunt/path-traversal.md",
    "directory traversal": "skills/hunt/path-traversal.md",
    "cors": "skills/hunt/cors.md",
    "cross-origin resource sharing": "skills/hunt/cors.md",
    "csrf": "skills/hunt/csrf.md",
    "cross-site request forgery": "skills/hunt/csrf.md",
    "graphql": "skills/hunt/graphql.md",
    "api": "skills/hunt/api-testing.md",
    "api testing": "skills/hunt/api-testing.md",
    "file upload": "skills/hunt/file-upload.md",
    "unrestricted file upload": "skills/hunt/file-upload.md",
    "subdomain takeover": "skills/hunt/subdomain-takeover.md",
    "open redirect": "skills/hunt/open-redirect.md",
    "host header": "skills/hunt/host-header.md",
    "host header injection": "skills/hunt/host-header.md",
    "cache poisoning": "skills/hunt/cache-poisoning.md",
    "web cache poisoning": "skills/hunt/cache-poisoning.md",
    "http smuggling": "skills/hunt/http-smuggling.md",
    "request smuggling": "skills/hunt/http-smuggling.md",
    "jwt": "skills/hunt/jwt.md",
    "json web token": "skills/hunt/jwt.md",
    "websocket": "skills/hunt/websocket.md",
    "prototype pollution": "skills/hunt/prototype-pollution.md",
    "mass assignment": "skills/hunt/mass-assignment.md",
    "auth bypass": "skills/hunt/auth-bypass.md",
    "authentication bypass": "skills/hunt/auth-bypass.md",

    # Recon skills
    "recon": "skills/recon/recon-core.md",
    "reconnaissance": "skills/recon/recon-core.md",
    "js analysis": "skills/recon/js-analysis.md",
    "javascript analysis": "skills/recon/js-analysis.md",
    "secret scanning": "skills/recon/secret-scanning.md",
    "secrets": "skills/recon/secret-scanning.md",
    "surface mapping": "skills/recon/surface-mapping.md",
    "attack surface": "skills/recon/surface-mapping.md",
    "osint": "skills/recon/osint.md",
    "open source intelligence": "skills/recon/osint.md",
    "tech fingerprint": "skills/recon/tech-fingerprint.md",
    "technology fingerprinting": "skills/recon/tech-fingerprint.md",

    # Methodology skills
    "methodology": "skills/methodology/bb-methodology.md",
    "bug bounty methodology": "skills/methodology/bb-methodology.md",
    "redteam": "skills/methodology/redteam-mindset.md",
    "red team": "skills/methodology/redteam-mindset.md",
    "attack chain": "skills/methodology/redteam-mindset.md",

    # Reporting skills
    "report": "skills/reporting/report-writing.md",
    "reporting": "skills/reporting/report-writing.md",
    "severity": "skills/reporting/severity-calibration.md",
    "cvss": "skills/reporting/severity-calibration.md",
    "triage": "skills/reporting/triage-validation.md",

    # Enterprise skills
    "m365": "skills/enterprise/m365-entra.md",
    "microsoft 365": "skills/enterprise/m365-entra.md",
    "entra": "skills/enterprise/m365-entra.md",
    "azure ad": "skills/enterprise/m365-entra.md",
    "cloud iam": "skills/enterprise/cloud-iam.md",
    "aws iam": "skills/enterprise/cloud-iam.md",
    "gcp iam": "skills/enterprise/cloud-iam.md",
    "azure iam": "skills/enterprise/cloud-iam.md",
    "okta": "skills/enterprise/okta.md",
    "vcenter": "skills/enterprise/vcenter.md",
    "vmware": "skills/enterprise/vcenter.md",
    "sharepoint": "skills/enterprise/sharepoint.md",
    "apk": "skills/enterprise/apk-redteam.md",
    "android": "skills/enterprise/apk-redteam.md",
    "mobile": "skills/enterprise/apk-redteam.md",
    "supply chain": "skills/enterprise/supply-chain.md",
}


def get_skill(query: str) -> str | None:
    """Return skill file path for a given query string."""
    query_lower = query.lower().strip()

    # Exact match
    if query_lower in SKILL_MAP:
        return SKILL_MAP[query_lower]

    # Partial match
    for key, skill_path in SKILL_MAP.items():
        if key in query_lower or query_lower in key:
            return skill_path

    return None


def get_skills_for_target(target_description: str) -> list[str]:
    """Return ordered list of skills to load based on target description."""
    skills = []
    desc_lower = target_description.lower()

    # Always start with methodology
    skills.append("skills/methodology/bb-methodology.md")

    # Add skills based on keywords in description
    keyword_skill_map = {
        "login": "skills/hunt/auth-bypass.md",
        "auth": "skills/hunt/auth-bypass.md",
        "upload": "skills/hunt/file-upload.md",
        "file": "skills/hunt/file-upload.md",
        "search": "skills/hunt/xss.md",
        "api": "skills/hunt/api-testing.md",
        "graphql": "skills/hunt/graphql.md",
        "xml": "skills/hunt/xxe.md",
        "template": "skills/hunt/ssti.md",
        "redirect": "skills/hunt/open-redirect.md",
        "user": "skills/hunt/idor.md",
        "id": "skills/hunt/idor.md",
        "websocket": "skills/hunt/websocket.md",
        "proxy": "skills/hunt/ssrf.md",
        "url": "skills/hunt/ssrf.md",
        "admin": "skills/hunt/idor.md",
    }

    for keyword, skill_path in keyword_skill_map.items():
        if keyword in desc_lower and skill_path not in skills:
            skills.append(skill_path)

    return skills


def list_all_skills() -> dict:
    """Return all available skills organized by category."""
    return {
        "hunt": [
            "skills/hunt/xss.md",
            "skills/hunt/sqli.md",
            "skills/hunt/ssrf.md",
            "skills/hunt/idor.md",
            "skills/hunt/rce.md",
            "skills/hunt/xxe.md",
            "skills/hunt/ssti.md",
            "skills/hunt/lfi.md",
            "skills/hunt/path-traversal.md",
            "skills/hunt/cors.md",
            "skills/hunt/csrf.md",
            "skills/hunt/graphql.md",
            "skills/hunt/api-testing.md",
            "skills/hunt/file-upload.md",
            "skills/hunt/subdomain-takeover.md",
            "skills/hunt/open-redirect.md",
            "skills/hunt/host-header.md",
            "skills/hunt/cache-poisoning.md",
            "skills/hunt/http-smuggling.md",
            "skills/hunt/jwt.md",
            "skills/hunt/websocket.md",
            "skills/hunt/prototype-pollution.md",
            "skills/hunt/mass-assignment.md",
            "skills/hunt/auth-bypass.md",
        ],
        "recon": [
            "skills/recon/recon-core.md",
            "skills/recon/js-analysis.md",
            "skills/recon/secret-scanning.md",
            "skills/recon/surface-mapping.md",
            "skills/recon/osint.md",
            "skills/recon/tech-fingerprint.md",
        ],
        "methodology": [
            "skills/methodology/bb-methodology.md",
            "skills/methodology/redteam-mindset.md",
        ],
        "reporting": [
            "skills/reporting/report-writing.md",
            "skills/reporting/severity-calibration.md",
            "skills/reporting/triage-validation.md",
        ],
        "enterprise": [
            "skills/enterprise/m365-entra.md",
            "skills/enterprise/cloud-iam.md",
            "skills/enterprise/okta.md",
            "skills/enterprise/vcenter.md",
            "skills/enterprise/sharepoint.md",
            "skills/enterprise/apk-redteam.md",
            "skills/enterprise/supply-chain.md",
        ],
    }


if __name__ == "__main__":
    # Quick test
    print(get_skill("xss"))
    print(get_skill("ssrf"))
    print(get_skills_for_target("login form with file upload"))
