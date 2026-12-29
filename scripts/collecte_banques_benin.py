import json
import os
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
TIMEOUT = 20
OUTPUT_PATH = "data/veille_banques_benin.json"

SUPABASE_URL = os.getenv("SUPABASE_URL", "").rstrip("/")
SUPABASE_SERVICE_KEY = os.getenv("SUPABASE_SERVICE_KEY", "")
SUPABASE_SCHEMA = "banques_benin"
SUPABASE_TABLE = "sources_veille_banques"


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


def collect_source(sigle: str, nom_banque: str, base_url: str) -> list[dict]:
    items = []
    seen_urls = set()

    try:
        resp = requests.get(base_url, headers=HEADERS, timeout=TIMEOUT)
        resp.raise_for_status()
    except Exception as exc:
        print(f"[WARN] {sigle} ({base_url}) inaccessible : {exc}")
        return items

    soup = BeautifulSoup(resp.text, "html.parser")
    now_iso = datetime.now(timezone.utc).isoformat()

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

    print(f"[OK] {sigle} : {len(items)} lien(s) retenu(s)")
    return items


def push_to_supabase(rows: list[dict]) -> None:
    if not rows:
        print("[INFO] Aucune ligne à envoyer vers Supabase.")
        return

    if not SUPABASE_URL or not SUPABASE_SERVICE_KEY:
        print("[WARN] Variables SUPABASE_URL ou SUPABASE_SERVICE_KEY manquantes.")
        return

    endpoint = f"{SUPABASE_URL}/rest/v1/{SUPABASE_TABLE}?on_conflict=url"
    headers = {
        "apikey": SUPABASE_SERVICE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_KEY}",
        "Content-Type": "application/json",
        "Content-Profile": SUPABASE_SCHEMA,
        "Prefer": "resolution=merge-duplicates,return=minimal",
    }

    resp = requests.post(endpoint, headers=headers, json=rows, timeout=TIMEOUT)
    if resp.status_code in (200, 201, 204):
        print(f"[OK] {len(rows)} ligne(s) envoyée(s) vers Supabase.")
    else:
        print(f"[ERR] Supabase {resp.status_code} : {resp.text}")


def main() -> None:
    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    all_items = []

    for sigle, (nom_banque, url) in SOURCES.items():
        all_items.extend(collect_source(sigle, nom_banque, url))

    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(all_items, f, ensure_ascii=False, indent=2)

    print(f"[DONE] Total : {len(all_items)} élément(s) sauvegardé(s) dans {OUTPUT_PATH}")
    push_to_supabase(all_items)


if __name__ == "__main__":
    main()
