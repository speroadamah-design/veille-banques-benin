import json
import os
import socket
import uuid
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

# Banques, régulateur et association professionnelle au Bénin (16 acteurs)
SOURCES = {
    "CORIS": ("Coris Bank International Bénin", "https://www.coris-bank.bj/"),
    "BOA": ("Bank of Africa Bénin", "https://www.boabenin.com/"),
    "ECOBANK": ("Ecobank Bénin", "https://ecobank.com/bj/personal-banking"),
    "SG_BENIN": ("Société Générale Bénin", "https://societegenerale.bj/fr/"),
    "NSIA": ("NSIA Banque Bénin", "https://www.nsiabanque.bj/"),
    "UBA": ("UBA Bénin", "https://www.ubabenin.com/"),
    "ORABANK": ("Orabank Bénin", "https://www.orabank.net/fr/filiale/benin"),
    "BGFI": ("BGFIBank Bénin", "https://benin.bgfibank.com/"),
    "BSIC": ("BSIC Bénin", "https://bsicbank.com/benin/"),
    "BIBE": ("BIIC (ex-BIBE/BAIC)", "https://www.biic-bank.com/"),
    "CCEI": ("CCEI Bank Bénin", "https://www.cceibankbenin.com/"),
    "CBAO": ("CBAO Bénin (Attijariwafa)", "https://cbaobank.com/"),
    "ATLANTIQUE": ("Banque Atlantique Bénin", "https://www.banqueatlantique.net/bn/"),
    "BANGE": ("Bange Bank Bénin", "https://bangebj.com/"),
    "BCEAO": ("BCEAO (Bénin)", "https://www.bceao.int/fr/communique-presse"),
    "APBEF": ("APBEF Bénin", "https://www.apbefbenin.org/"),
}

# URLs candidates de repli si DNS/connexion échoue
URL_FALLBACKS = {
    "CORIS": ["https://coris-bank.bj/"],
    "CCEI": ["https://cceibankbenin.com/"],
    "APBEF": ["https://apbefbenin.org/"],
    "BOA": ["https://boabenin.com/"],
    "BGFI": ["https://www.bgfibank.com/"],
}

# Repli documentaire/groupe uniquement si 403_WAF sur le runner
WAF_FALLBACKS = {
    "NSIA": ["https://www.nsiabanque.com/"],
    "BSIC": ["https://bsicbank.com/"],
    "ORABANK": ["https://www.orabank.net/"],
}

AXE_KEYWORDS = {
    "relations_etat_banques": (
        "tresor", "trésor", "souverain", "obligation", "bon du tresor", "bon du trésor",
        "dette", "etat", "état", "arriere", "arriéré", "financement public", "marche financier",
    ),
    "macroeconomie": (
        "pib", "croissance", "inflation", "macro", "conjoncture", "risque systemique",
        "risque systémique", "liquidite", "liquidité", "defaut", "défaut", "volatilite",
    ),
    "developpement_sectoriel": (
        "pme", "inclusion", "microfinance", "startup", "innovation", "sectoriel",
        "developpement", "développement", "impact", "credit", "crédit",
    ),
    "reglementation_bceao": (
        "bale", "bâle", "prudentiel", "ratio", "fonds propres", "capital", "bceao",
        "directeur", "politique monetaire", "politique monétaire", "taux directeur",
        "supervision", "conformite", "conformité", "umoa", "uemoa",
    ),
    "politiques_publiques_ppp": (
        "ppp", "partenariat public", "programme", "bad", "afd", "enabel", "banque mondiale",
        "subvention", "garantie", "fonds de garantie",
    ),
}

SECTEUR_KEYWORDS = {
    "agriculture": ("agric", "coton", "anacarde", "agro", "elevage", "élevage", "rural", "intrants"),
    "industrie": ("indust", "manufact", "usine", "zone industrielle", "gdiz", "transformation"),
    "infrastructures_energie_telecoms": (
        "infrastructure", "route", "port", "energie", "énergie", "electricite", "électricité",
        "telecom", "télécom", "fibre", "transport", "logistique",
    ),
    "pme_inclusion_financiere": ("pme", "tpe", "pmi", "inclusion", "femme", "jeune", "artisan", "epargne", "épargne"),
    "souverain_tresor_marches": ("tresor", "trésor", "oat", "bt", "brvm", "emprunt", "obligataire", "emission", "émission"),
    "transition_energetique": ("solaire", "climat", "vert", "carbone", "transition energetique", "transition énergétique", "esg"),
    "commerce_services": ("commerce", "export", "import", "douane", "tourisme", "immobilier", "service"),
}

BASE_KEYWORDS = (
    "rapport", "annuel", "bilan", "financier", "communique", "communiqué",
    "tarif", "condition", "taux", "publication", "actualite", "actualité",
    "resultat", "résultat", "pdf",
) + tuple(kw for group in AXE_KEYWORDS.values() for kw in group)

DOC_EXTENSIONS = (".pdf", ".xls", ".xlsx", ".csv", ".doc", ".docx")
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
}
TIMEOUT = 30
OUTPUT_PATH = "data/veille_banques_benin.json"
MANUAL_SOURCES_PATH = "data/sources_manuelles_benin.json"

SUPABASE_URL = os.getenv("SUPABASE_URL", "").rstrip("/")
SUPABASE_SERVICE_KEY = os.getenv("SUPABASE_SERVICE_KEY", "")
SUPABASE_SCHEMA = "banques_benin"
SUPABASE_TABLE = "sources_veille_banques"
SUPABASE_LOGS_TABLE = "run_logs"


def is_document(url: str) -> bool:
    return urlparse(url).path.lower().endswith(DOC_EXTENSIONS)


def classify_content(title: str, url: str, sigle: str) -> tuple[list[str], list[str], int]:
    text = f"{title} {url}".lower()
    axes = [axe for axe, kws in AXE_KEYWORDS.items() if any(k in text for k in kws)]
    if sigle == "BCEAO" and "reglementation_bceao" not in axes:
        axes.append("reglementation_bceao")

    secteurs = [sec for sec, kws in SECTEUR_KEYWORDS.items() if any(k in text for k in kws)]

    score = len(axes) * 2 + len(secteurs) * 2
    if is_document(url):
        score += 3
    if any(k in text for k in ("rapport", "annuel", "bilan", "resultat", "résultat", "communique", "communiqué")):
        score += 2

    return sorted(axes), sorted(secteurs), min(score, 20)


def is_relevant(title: str, url: str, sigle: str) -> bool:
    text = f"{title} {url}".lower()
    if is_document(url) or any(k in text for k in BASE_KEYWORDS):
        return True
    axes, secteurs, _ = classify_content(title, url, sigle)
    return bool(axes or secteurs)


def classify_error(exc: Exception) -> tuple[str, int | None]:
    msg = str(exc).lower()
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        code = exc.response.status_code
        return ("403_WAF" if code == 403 else "HTTP_ERR"), code
    if isinstance(exc, requests.Timeout) or "timed out" in msg or "read timeout" in msg:
        return "TIMEOUT", None
    if isinstance(exc, (socket.gaierror, requests.ConnectionError)) and (
        "name or service not known" in msg or "temporary failure in name resolution" in msg
    ):
        return "DNS_ERR", None
    if "connection refused" in msg:
        return "CONN_REFUSED", None
    return "HTTP_ERR", None


def fetch_html(url: str) -> tuple[str | None, str, int | None, str | None]:
    last_statut, last_code, last_err = "HTTP_ERR", None, None
    for _ in range(2):
        try:
            resp = requests.get(url, headers=HEADERS, timeout=TIMEOUT)
            resp.raise_for_status()
            return resp.text, "OK", resp.status_code, None
        except Exception as exc:
            statut, code = classify_error(exc)
            last_statut, last_code, last_err = statut, code, str(exc)[:400]
            if statut in ("DNS_ERR", "403_WAF", "CONN_REFUSED"):
                break
    return None, last_statut, last_code, last_err


def parse_links(html: str, base_url: str, sigle: str, nom_banque: str, now_iso: str) -> list[dict]:
    soup = BeautifulSoup(html, "html.parser")
    seen_urls = set()
    items = []

    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue

        full_url = urljoin(base_url, href)
        if not full_url.startswith(("http://", "https://")) or full_url in seen_urls:
            continue

        title = " ".join(a.get_text(" ", strip=True).split())
        if not title and is_document(full_url):
            title = os.path.basename(urlparse(full_url).path)

        if not title or len(title) < 4:
            continue

        if is_relevant(title, full_url, sigle):
            seen_urls.add(full_url)
            axes, secteurs, score = classify_content(title, full_url, sigle)
            items.append(
                {
                    "sigle": sigle,
                    "nom_banque": nom_banque,
                    "titre": title[:300],
                    "url": full_url,
                    "type": "document" if is_document(full_url) else "page",
                    "axes_analyse": axes,
                    "secteurs_cibles": secteurs,
                    "score_pertinence": score,
                    "collecte_le": now_iso,
                }
            )
    return items


def collect_source(sigle: str, nom_banque: str, base_url: str, run_id: str) -> tuple[list[dict], dict]:
    now_iso = datetime.now(timezone.utc).isoformat()
    candidates = [base_url] + URL_FALLBACKS.get(sigle, [])

    html = None
    used_url = base_url
    statut, code, err = "HTTP_ERR", None, None

    for candidate in candidates:
        html, statut, code, err = fetch_html(candidate)
        used_url = candidate
        if html is not None:
            break

    items: list[dict] = []
    if html is not None:
        items = parse_links(html, used_url, sigle, nom_banque, now_iso)
        print(f"[OK] {sigle} : {len(items)} lien(s) retenu(s) ({used_url})")
    else:
        print(f"[WARN] {sigle} ({used_url}) [{statut}] : {err}")
        if statut == "403_WAF":
            for fb_url in WAF_FALLBACKS.get(sigle, []):
                fb_html, _, _, _ = fetch_html(fb_url)
                if fb_html is not None:
                    items = parse_links(fb_html, fb_url, sigle, nom_banque, now_iso)
                    print(f"[FALLBACK] {sigle} : {len(items)} lien(s) via {fb_url}")
                    break

    log_row = {
        "run_id": run_id,
        "sigle": sigle,
        "nom_banque": nom_banque,
        "url_testee": used_url,
        "statut": statut,
        "http_code": code,
        "nb_liens": len(items),
        "detail_erreur": err,
        "execute_le": now_iso,
    }
    return items, log_row


def load_manual_sources() -> list[dict]:
    if not os.path.exists(MANUAL_SOURCES_PATH):
        return []
    try:
        with open(MANUAL_SOURCES_PATH, encoding="utf-8") as f:
            data = json.load(f)
    except Exception as exc:
        print(f"[WARN] Lecture {MANUAL_SOURCES_PATH} ignorée : {exc}")
        return []

    if not isinstance(data, list):
        return []

    now_iso = datetime.now(timezone.utc).isoformat()
    cleaned: list[dict] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        sigle = str(row.get("sigle", "")).strip()
        url = str(row.get("url", "")).strip()
        if not sigle or not url.startswith(("http://", "https://")):
            continue
        nom_banque = str(row.get("nom_banque") or SOURCES.get(sigle, (sigle, ""))[0]).strip()
        titre = str(row.get("titre") or url).strip()[:300]
        axes, secteurs, score = classify_content(titre, url, sigle)
        cleaned.append(
            {
                "sigle": sigle,
                "nom_banque": nom_banque,
                "titre": titre,
                "url": url,
                "type": row.get("type") or ("document" if is_document(url) else "page"),
                "axes_analyse": row.get("axes_analyse") if isinstance(row.get("axes_analyse"), list) else axes,
                "secteurs_cibles": row.get("secteurs_cibles") if isinstance(row.get("secteurs_cibles"), list) else secteurs,
                "score_pertinence": int(row.get("score_pertinence", score)),
                "collecte_le": row.get("collecte_le") or now_iso,
            }
        )
    if cleaned:
        print(f"[INFO] {len(cleaned)} source(s) manuelle(s) chargée(s) depuis {MANUAL_SOURCES_PATH}")
    return cleaned


def deduplicate_by_url(rows: list[dict]) -> list[dict]:
    by_url: dict[str, dict] = {}
    for row in rows:
        by_url[row["url"]] = row
    return list(by_url.values())


def push_rows(table: str, rows: list[dict], conflict_col: str | None = None) -> None:
    if not rows:
        return
    if not SUPABASE_URL or not SUPABASE_SERVICE_KEY:
        print("[WARN] Variables SUPABASE_URL ou SUPABASE_SERVICE_KEY manquantes.")
        return

    endpoint = f"{SUPABASE_URL}/rest/v1/{table}"
    headers = {
        "apikey": SUPABASE_SERVICE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_KEY}",
        "Content-Type": "application/json",
        "Content-Profile": SUPABASE_SCHEMA,
    }
    if conflict_col:
        endpoint += f"?on_conflict={conflict_col}"
        headers["Prefer"] = "resolution=merge-duplicates,return=minimal"
    else:
        headers["Prefer"] = "return=minimal"

    resp = requests.post(endpoint, headers=headers, json=rows, timeout=TIMEOUT)
    if resp.status_code in (200, 201, 204):
        print(f"[OK] {len(rows)} ligne(s) envoyée(s) vers {SUPABASE_SCHEMA}.{table}.")
    else:
        print(f"[ERR] Supabase {table} {resp.status_code} : {resp.text}")


def main() -> None:
    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    run_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"

    all_items: list[dict] = []
    all_logs: list[dict] = []

    for sigle, (nom_banque, url) in SOURCES.items():
        items, log_row = collect_source(sigle, nom_banque, url, run_id)
        all_items.extend(items)
        all_logs.append(log_row)

    merged_items = deduplicate_by_url(all_items + load_manual_sources())

    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(merged_items, f, ensure_ascii=False, indent=2)

    print(f"[DONE] Run {run_id} : {len(merged_items)} élément(s) sauvegardé(s) dans {OUTPUT_PATH}")
    push_rows(SUPABASE_TABLE, merged_items, conflict_col="url")
    push_rows(SUPABASE_LOGS_TABLE, all_logs, conflict_col=None)


if __name__ == "__main__":
    main()
