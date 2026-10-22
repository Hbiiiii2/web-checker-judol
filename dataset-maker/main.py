#!/usr/bin/env python3
"""
DATASET MAKER — Web Checker Judol / Malicious URL
Generate, enrich, and clean datasets with 14 ML numerical features
compatible with train.py and app.py.
"""

import os
import re
import sys
import json
import math
import random
import argparse
from urllib.parse import urlparse
import pandas as pd
from openai import OpenAI

# ============================================
# CONFIGURATION
# ============================================

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "")

DEFAULT_MODEL = "dots-studio/dots-3-note-preview:free"

RAW_CSV = "merged_dataset.csv"
CLEAN_CSV = "merged_dataset_clean.csv"

# ============================================
# KEYWORD & HEURISTIC DICTIONARIES (SAMA DENGAN APP.PY)
# ============================================

JUDOL_KEYWORDS = [
    "slot", "gacor", "maxwin", "jackpot", "togel", "toto",
    "poker", "casino", "betting", "taruhan", "judi", "rtp",
    "scatter", "pragmatic", "pg soft", "zeus", "mahjong",
    "olympus", "bonus", "deposit", "withdraw", "spin",
    "live casino", "sportsbook", "parlay", "mix parlay",
    "agen slot", "situs slot", "daftar slot", "login slot",
    "bocoran", "gampang menang", "jp", "hoki", "lucky",
    "77", "88", "99", "168", "777", "888",
]

SUSPICIOUS_SUBDOMAINS = [
    "slot", "gacor", "judol", "maxwin", "togel", "bet",
    "casino", "poker", "live", "jackpot", "bonus",
]

REDIRECT_INDICATORS = [
    "redirect", "redir", "go", "out", "click", "track",
    "ref", "aff", "affiliate", "link", "url", "visit",
]

SUSPICIOUS_TLDS = {
    "vip", "xyz", "top", "live", "club", "online", "site",
    "win", "bet", "casino", "poker", "link", "fun", "pro"
}

OPERATIONAL_JUDOL_KEYWORDS = [
    "slot", "gacor", "maxwin", "rtp", "scatter", "pragmatic", "zeus",
    "mahjong", "olympus", "deposit", "withdraw", "wd", "depo", "live casino",
    "sportsbook", "parlay", "agen slot", "situs slot", "daftar slot",
    "login slot", "link alternatif", "bocoran slot", "toto macau",
    "bandar togel", "free spin", "jackpot", "taruhan", "poker",
    # Ad network & Shadow carriers
    "profitablecpmrate", "vivodemisrentas", "namebrain", "vitting",
    "adsterra", "monetag", "exoclick", "propellerads", "popads",
    "raw_ip_host_shadow_site", "judol_ad_network_scripts", "idmuvi-footerbanner"
]

KNOWN_JUDOL_AD_NETWORKS = [
    "profitablecpmrate.com", "vivodemisrentas.net", "namebrain.org",
    "vitting.org", "adsterra.com", "monetag.com", "exoclick.com",
    "propellerads.com", "popads.net", "popcash.net", "clickadu.com",
    "hilltopads.com", "adtrue.com"
]

PIRACY_JUDOL_AFFILIATES = [
    "lk21", "layarkaca21", "indoxxi", "rebahin", "dunia21",
    "layartancap21", "lk21new", "nontonmovie", "cinemaindo", "bioskopkeren"
]

BANNER_CONTAINER_KEYWORDS = [
    "footerbanner", "idmuvi-footerbanner", "floating-banner", "floating-ad",
    "iklan-banner", "banner-judol", "ads-wrapper", "sponsor-banner"
]

def is_ip_host(netloc: str) -> bool:
    host = netloc.split(":")[0]
    parts = host.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)

REPORTING_KEYWORDS = [
    "berita", "news", "dinas", "pemkot", "pemkab", "polisi", "bareskrim",
    "polda", "polres", "satgas", "penertiban", "razia", "tersangka",
    "bansos", "kemenkomdigi", "kominfo", "korban", "kasus", "ancam",
    "cabut", "ditangkap", "sidang", "vonis", "penjara", "editorial",
    "wartawan", "jurnalis", "redaksi", "hukum", "pasal", "article",
    "detail", "opini", "majelis", "hakim", "pengadilan", "kejaksaan",
    "jaksa", "sipp", "kasasi", "banding", "dakwaan", "terdakwa",
    "hukuman", "deportasi", "dideportasi", "divonis", "penyidik", "tribunal",
    "kronologi", "pelaku", "sanksi", "barang bukti", "tindak pidana"
]

TRUSTED_NEWS_DOMAINS = [
    "detik.com", "kompas.com", "tempo.co", "cnnindonesia.com",
    "tribunnews.com", "antaranews.com", "kumparan.com", "tirto.id",
    "liputan6.com", "merdeka.com", "republika.co.id", "sindonews.com",
    "suara.com", "bisnis.com", "idntimes.com", "jawapos.com",
    "bbc.com", "cnbcindonesia.com", "viva.co.id", "jpnn.com"
]

# ============================================
# FEATURE EXTRACTION ENGINE (14 NUMERICAL FEATURES)
# ============================================

def calculate_entropy(text: str) -> float:
    """Shannon entropy: domain acak biasanya bernilai tinggi."""
    if not text:
        return 0.0
    prob = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in prob if p > 0)


def count_keyword_matches(keyword_list: list, text: str, word_tokens: set = None) -> int:
    """Hitung kemunculan kata kunci dengan batas kata (word boundary)."""
    if not text:
        return 0
    text_lower = text.lower()
    if word_tokens is None:
        word_tokens = set(re.findall(r'[a-zA-Z0-9]+', text_lower))
    
    count = 0
    for kw in keyword_list:
        kw_l = kw.lower()
        if " " in kw_l or "-" in kw_l or "_" in kw_l:
            if re.search(r'\b' + re.escape(kw_l) + r'\b', text_lower):
                count += 1
        else:
            if kw_l in word_tokens:
                count += 1
    return count


def extract_features(url: str, title: str = "", meta_description: str = "", triggered_signals: str = "") -> dict:
    """
    Ekstraksi 14 fitur numerik identik dengan app.py dan train.py.
    """
    url = str(url or "").strip()
    title = str(title or "").strip()
    meta_description = str(meta_description or "").strip()
    triggered_signals = str(triggered_signals or "").strip()

    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    full_url = url.lower()
    combined = f"{url} {title} {meta_description} {triggered_signals}".lower()

    # Structural
    url_length = len(url)
    domain_length = len(domain)
    path_length = len(path)
    dot_count = full_url.count(".")
    dash_count = full_url.count("-")
    digit_count = sum(c.isdigit() for c in full_url)
    special_chars = sum(not c.isalnum() for c in full_url)
    is_https = 1 if url.startswith("https") else 0

    # Entropy
    domain_entropy = calculate_entropy(domain)

    # Sinyal Ad Networks, Shadow IP, dan Piracy Judol Carrier
    has_ad_networks = any(an in combined for an in KNOWN_JUDOL_AD_NETWORKS)
    has_piracy_affiliate = any(p in combined for p in PIRACY_JUDOL_AFFILIATES)
    has_banner_container = any(b in combined for b in BANNER_CONTAINER_KEYWORDS)
    raw_ip = 1 if (is_ip_host(domain) or "raw_ip_host" in combined) else 0

    shadow_signals = (
        (3 if has_ad_networks else 0) +
        (3 if (has_piracy_affiliate and (raw_ip or has_ad_networks or has_banner_container)) else 0) +
        (2 if raw_ip else 0)
    )

    # Tokenisasi kata yang akurat untuk URL & teks
    words = re.findall(r'[a-zA-Z0-9]+', combined)
    word_tokens = set(w.lower() for w in words)
    total_words = max(len(words), 1)

    # Keyword hits dengan word boundary
    judol_hits_text = count_keyword_matches(JUDOL_KEYWORDS, combined, word_tokens)
    judol_hits_domain = count_keyword_matches(JUDOL_KEYWORDS, f"{domain} {path}", word_tokens)

    reporting_hits = count_keyword_matches(REPORTING_KEYWORDS, combined, word_tokens)
    is_trusted_news = any(media in domain for media in TRUSTED_NEWS_DOMAINS)
    operational_hits = count_keyword_matches(OPERATIONAL_JUDOL_KEYWORDS, combined, word_tokens) + shadow_signals

    # Deteksi konteks berita / pelaporan jurnalistik
    if (is_trusted_news or reporting_hits >= 1) and operational_hits == 0 and not raw_ip:
        judol_hits_total = 0
    else:
        judol_hits_total = judol_hits_text + judol_hits_domain + shadow_signals

    keyword_density = judol_hits_total / total_words

    # Repeated words
    word_counts = {}
    for w in words:
        w_l = w.lower()
        word_counts[w_l] = word_counts.get(w_l, 0) + 1
    repeated_words_count = sum(1 for v in word_counts.values() if v > 1)

    # Ratios
    symbol_ratio = special_chars / max(url_length, 1)

    # Suspicious subdomain
    subdomain_parts = domain.split(".")
    suspicious_sub = sum(1 for part in subdomain_parts if any(kw in part for kw in SUSPICIOUS_SUBDOMAINS))
    suspicious_subdomain_score = min(suspicious_sub / max(len(subdomain_parts), 1), 1.0)

    # Redirect indicators
    redirect_hits = sum(1 for kw in REDIRECT_INDICATORS if kw in path)
    redirect_indicator_score = min(redirect_hits / max(len(path.split("/")), 1), 1.0)

    return {
        "url_length": url_length,
        "domain_length": domain_length,
        "path_length": path_length,
        "dot_count": dot_count,
        "dash_count": dash_count,
        "digit_count": digit_count,
        "special_char_count": special_chars,
        "https": is_https,
        "keyword_density": keyword_density,
        "repeated_words_count": repeated_words_count,
        "symbol_ratio": symbol_ratio,
        "domain_entropy": domain_entropy,
        "suspicious_subdomain_score": suspicious_subdomain_score,
        "redirect_indicator_score": redirect_indicator_score,
    }


def enrich_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Menghitung 14 fitur numerik untuk setiap baris dataframe."""
    print("[INFO] Computing 14 numerical features for dataset rows...")
    features_list = []
    for _, row in df.iterrows():
        feat = extract_features(
            url=row.get("url", ""),
            title=row.get("title", ""),
            meta_description=row.get("meta_description", ""),
            triggered_signals=row.get("triggered_signals", "")
        )
        features_list.append(feat)

    features_df = pd.DataFrame(features_list)
    for col in features_df.columns:
        df[col] = features_df[col]
    return df

# ============================================
# LLM GENERATOR (OPENROUTER)
# ============================================

SYSTEM_PROMPT = """You are an expert cybersecurity dataset engineer specializing in Indonesian web threats and online gambling (judi online / judol) detection.
Always output a strictly valid JSON array of objects without markdown formatting or code blocks.
Each object must have these exact keys:
- "url": string (full URL with http/https)
- "title": string (realistic page title in Indonesian or English)
- "meta_description": string (realistic meta description)
- "label": string (strictly either "judol" or "safe")
- "triggered_signals": string (space-separated keywords or signals)
"""

def build_llm_prompt(count: int = 20, target_type: str = "balanced") -> str:
    """Prompt terstruktur untuk generate dataset realistis."""
    if target_type == "judol":
        instruction = f"""Generate {count} unique realistic JUDI ONLINE (judol) records.
Include diverse patterns:
1. Slot gacor / pragmatic play / maxwin / rtp live / toto togel domains with suspicious TLDs (.xyz, .vip, .top, .club, .win, .online).
2. Compromised Indonesian government and university websites (e.g. .go.id, .ac.id, .sch.id) infected with judol paths and defacements (very common in Indonesia, e.g. https://dinas.pemkab.go.id/files/slot-gacor-maxwin).
3. Redirect / affiliate URLs with parameters (?ref=, ?aff=, /go/, /link/).
Ensure realistic Indonesian title, meta description, and triggered_signals for each."""
    elif target_type == "safe":
        instruction = f"""Generate {count} unique realistic SAFE and LEGITIMATE web records (label: "safe").
Include diverse patterns:
1. Indonesian government (.go.id) portals (Kemenkeu, Kemkes, Kominfo, BPS, Pajak).
2. Indonesian universities (.ac.id) portals (UI, ITB, UGM, Unair, BSI).
3. Indonesian mainstream media (Detik, Kompas, Tempo, Tirto).
4. Trusted E-commerce, banking, and blogs (Tokopedia, Shopee, BCA, Mandiri, Medium, Github).
Ensure realistic clean title, meta description, and empty/clean triggered_signals."""
    else:
        judol_n = count // 2
        safe_n = count - judol_n
        instruction = f"""Generate {count} unique web records: exactly {judol_n} with label "judol" and {safe_n} with label "safe".
For "judol": Include real Indonesian gambling patterns (slot gacor, pragmatic, maxwin, compromised .go.id/.ac.id, suspicious TLDs).
For "safe": Include real legitimate Indonesian portals (government .go.id, university .ac.id, news media, e-commerce, banking).
Ensure realistic titles, descriptions, and triggered_signals."""

    return f"""{instruction}

Output format:
[
  {{
    "url": "https://example.com/path",
    "title": "Page Title",
    "meta_description": "Meta description content",
    "label": "judol",
    "triggered_signals": "slot gacor maxwin 777"
  }}
]
Do not wrap in markdown or backticks. Return raw JSON array only."""


def generate_with_llm(client: OpenAI, model_name: str, count: int = 20, target_type: str = "balanced") -> list[dict]:
    """Panggil OpenRouter API untuk mendapatkan baris data baru."""
    prompt = build_llm_prompt(count=count, target_type=target_type)
    print(f"[INFO] Requesting {count} '{target_type}' rows from OpenRouter ({model_name})...", flush=True)

    try:
        response = client.chat.completions.create(
            model=model_name,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            temperature=0.85,
            timeout=25.0,
        )

        raw = response.choices[0].message.content.strip()
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        raw = raw.strip()

        try:
            data = json.loads(raw)
            if isinstance(data, list):
                return data
        except Exception as exc:
            print(f"[WARN] Failed to parse JSON directly: {exc}", flush=True)
            start = raw.find("[")
            end = raw.rfind("]")
            if start != -1 and end != -1:
                data = json.loads(raw[start:end+1])
                if isinstance(data, list):
                    return data
    except Exception as api_err:
        print(f"[ERROR] OpenRouter API error ({api_err}). Akan menggunakan generator seed sebagai fallback.", flush=True)

    return []

# ============================================
# SEED GENERATOR (OFFLINE / FAST MODE)
# ============================================

def generate_seed_dataset(count: int = 400) -> list[dict]:
    """
    Generator dataset sintetis realistis bawaan (tanpa API OpenRouter).
    Menghasilkan sampel seimbang (judol & safe), termasuk sampel berita/pemerintah
    yang memuat kata 'judol' dalam konteks pelaporan jurnalistik (negative samples).
    """
    print(f"[INFO] Generating {count} seed dataset rows via synthetic combinatorial generator...", flush=True)
    records = []

    # ========================
    # 1. KOMPONEN JUDOL
    # ========================
    judol_brands = [
        "zeus", "olympus", "mahjong", "gates", "pragmatic", "habanero",
        "sweetbonanza", "koi", "starlight", "nexus", "spadegaming", "microgaming"
    ]
    judol_subnames = [
        "slot777", "gacor88", "maxwin99", "hoki168", "jp-paus", "rtp-live",
        "toto-macau", "rajawin", "bet-vip", "slot-dana", "slot-pulsa", "king-slot"
    ]
    judol_tlds = [
        "xyz", "vip", "top", "live", "club", "online", "site", "win", "bet", "pro", "link", "fun"
    ]
    hacked_domains = [
        "dinas.pemkab.go.id", "bappeda.kotakab.go.id", "dispora.prov.go.id", "bkpsdm.kab.go.id",
        "lppm.univ.ac.id", "journal.campus.ac.id", "repository.inst.ac.id", "perpustakaan.sch.id",
        "jdih.kota.go.id", "dprd.kab.go.id", "alumni.univ.ac.id"
    ]
    judol_paths = [
        "slot-gacor-hari-ini", "daftar-akun-vip-maxwin", "link-alternatif-rtp-live",
        "bocoran-slot-pragmatic-play", "jackpot-terbesar-deposit-dana", "situs-toto-togel-4d",
        "slot-dana-tanpa-potongan", "login-situs-judi-online", "agen-slot-terpercaya-gampang-menang",
        "rtp-slot-tertinggi-hari-ini", "bonus-new-member-100-to-kecil", "poker-online-uang-asli"
    ]

    # ========================
    # 2. KOMPONEN SAFE (BERITA TENTANG JUDOL - NEGATIVE SAMPLES)
    # ========================
    news_judol_slugs = [
        "3-400-penerima-bansos-di-serang-terindikasi-judol-pemkot-ancam-cabut-bantuan",
        "polisi-tangkap-7-selebgram-promotor-situs-judi-online-slot-gacor",
        "satgas-pemberantasan-judol-blokir-ribuan-rekening-bank-dan-e-wallet",
        "kemenkomdigi-takedown-jutaan-konten-judi-online-dan-situs-slot-ilegal",
        "dinsos-tegaskan-bantuan-pkh-bisa-dicabut-jika-disalahgunakan-untuk-judol",
        "bareskrim-polri-ungkap-sindikat-judol-jaringan-kamboja-sita-miliaran-rupiah",
        "dpr-apresiasi-langkah-tegas-pemerintah-berantas-praktik-judi-online",
        "ppatk-temukan-transaksi-judi-online-capai-ratusan-triliun-rupiah",
        "menko-polkam-ingatkan-bahaya-adiksi-judol-terhadap-perekonomian-keluarga",
        "polres-metro-bongkar-markas-operator-judi-online-berkedok-kantor-it",
        "menteri-sosial-verifikasi-penerima-bansos-agar-bebas-dari-jeratan-judol",
        "kejaksaan-agung-tuntut-hukuman-maksimal-terdakwa-kasus-promosi-judol",
        "kominfo-gandeng-penyedia-jasa-internet-perketat-filtering-situs-judol",
        "polda-jabar-sita-ratusan-rekening-dan-gawai-milik-sindikat-slot-online",
        "pakar-hukum-ingatkan-ancaman-pidana-bagi-influencer-yang-iklan-judol"
    ]
    news_judol_titles = [
        "3.400 Penerima Bansos di Serang Terindikasi Judol, Pemkot Ancam Cabut Bantuan",
        "Bareskrim Polri Tangkap 7 Tersangka Promotor Judi Online Lintas Negara",
        "Kemenkomdigi dan OJK Bekukan 10.000 Rekening Penampung Dana Judol",
        "Satgas Pemberantasan Judi Online Sita Aset Rp 89 Miliar Milik Bandar Slot",
        "Dinas Sosial Pantau Ketat Penyaluran Bansos Agar Bebas dari Penyalahgunaan Judol",
        "PPATK Laporkan Perputaran Uang Judi Online Tembus Ratusan Triliun",
        "Pemerintah Kota Serang Ancam Coret Penerima Bansos yang Terlibat Judi Online",
        "Polisi Gerebek Kantor Sindikat Judol Berkedok Perusahaan Teknologi",
        "Kementerian Komdigi Perangi Peredaran Situs Slot Ilegal dan Konten Judi",
        "Kejaksaan Negeri Mulai Sidangkan Sindikat Operator Slot Online",
        "Penyidik Polda Tetapkan Lima Selebgram Sebagai Tersangka Kasus Endorse Judol",
        "Kemensos Gandeng Bareskrim Evaluasi Data Penerima Bantuan Terindikasi Judol"
    ]
    news_judol_descs = [
        "Dinas Sosial bersama Pemkot memperketat verifikasi data penerima bantuan sosial untuk mencegah penyalahgunaan anggaran untuk aktivitas judi online.",
        "Aparat penegak hukum dan kementerian terus menggencarkan operasi siber dan pemblokiran rekening terkait sindikat judi online ilegal.",
        "Kabar terbaru penindakan hukum tindak pidana siber dan penertiban platform judi online di Indonesia.",
        "Pemerintah pusat menegaskan komitmen tanpa kompromi dalam memberantas praktik judi online yang merugikan masyarakat.",
        "Laporan investigasi mendalam terkait aliran dana judi online dan penegakan sanksi tegas bagi oknum yang terlibat."
    ]
    news_domains = [
        "news.detik.com", "nasional.kompas.com", "nasional.tempo.co",
        "www.cnnindonesia.com", "www.tribunnews.com", "www.antaranews.com",
        "kumparan.com", "tirto.id", "www.liputan6.com", "www.merdeka.com"
    ]

    # ========================
    # 3. KOMPONEN SAFE (PORTAL RESMI & BERITA UMUM)
    # ========================
    general_safe_portals = [
        ("https://kemkes.go.id/id/layanan-publik", "Kementerian Kesehatan RI - Portal Resmi Layanan Kesehatan", "Informasi resmi layanan kesehatan dan rujukan faskes seluruh Indonesia.", "kemenkes layanan faskes bpjs kesehatan"),
        ("https://pajak.go.id/id/lapor-spt-tahunan", "Direktorat Jenderal Pajak - Panduan Lapor SPT Online", "Layanan pelaporan SPT tahunan secara elektronik melalui e-Filing DJP Online.", "djp pajak spt tahunan efiling npwp"),
        ("https://kemdikbud.go.id/main/blog/kurikulum-merdeka", "Kemendikbudristek - Kebijakan Kurikulum Merdeka", "Portal informasi implementasi Kurikulum Merdeka dan platform Merdeka Mengajar.", "kemdikbud kurikulum merdeka guru mengajar"),
        ("https://kominfo.go.id/content/berita", "Kementerian Komdigi RI - Siaran Pers & Berita Terkini", "Kanal berita dan publikasi regulasi digital dan telekomunikasi Indonesia.", "kominfo siaran pers regulasi digital"),
        ("https://bca.co.id/id/individu/produk/simpanan", "Bank Central Asia - Produk Simpanan & Tabungan", "Pilihan rekening tabungan dan deposito dengan kemudahan transaksi digital.", "bca tabungan deposito tahapan"),
        ("https://tokopedia.com/promo/belanja-hemat", "Tokopedia - Belanja Online Hemat & Terpercaya", "Temukan promo cashback dan gratis ongkir untuk jutaan produk kebutuhan harian.", "tokopedia belanja promo cashback gratis ongkir"),
        ("https://news.detik.com/berita/pemilu-nasional", "Detikcom - Berita Nasional dan Politik Terkini", "Informasi terupdate seputar kabar politik nasional, hukum, dan peristiwa daerah.", "detikcom berita nasional politik hukum"),
        ("https://kompas.com/tekno/read/tren-ai-2026", "Kompas Tekno - Perkembangan Tren Artificial Intelligence", "Analisis teknologi AI dan dampaknya terhadap produktivitas industri digital.", "kompas tekno tren teknologi ai"),
        ("https://github.com/trending/python", "GitHub - Trending Python Repositories Today", "Explore the most popular Python repositories and open source projects on GitHub.", "github open source trending python coding"),
        ("https://stackoverflow.com/questions/tagged/python", "Stack Overflow - Newest Python Programming Questions", "Community questions, answers, and solutions for Python developers worldwide.", "stackoverflow developer questions coding python"),
        ("https://ui.ac.id/penerimaan-mahasiswa-baru", "Universitas Indonesia - Jalur Masuk SIMAK UI", "Informasi pendaftaran mahasiswa baru jenjang sarjana dan pascasarjana UI.", "ui universitas indonesia simak pmb"),
        ("https://ugm.ac.id/id/penelitian/hibah-riset", "Universitas Gadjah Mada - Pengumuman Hibah Penelitian", "Program pendanaan riset inovatif dosen dan civitas akademika UGM.", "ugm penelitian riset dosen akademika"),
        ("https://itb.ac.id/berita/prestasi-mahasiswa-itb", "Institut Teknologi Bandung - Prestasi Mahasiswa ITB", "Dokumentasi capaian mahasiswa ITB di kompetisi sains dan teknologi tingkat dunia.", "itb prestasi mahasiswa teknologi"),
        ("https://shopee.co.id/flash-sale", "Shopee Indonesia - Flash Sale Setiap Hari", "Dapatkan diskon kilat hingga 90 persen untuk berbagai produk unggulan pilihan.", "shopee flash sale diskon belanja"),
        ("https://medium.com/topic/cybersecurity", "Medium - Top Cybersecurity Insights and Best Practices", "Read expert articles on network defense, web application security, and threat intel.", "medium cybersecurity security articles info")
    ]

    judol_count = count // 2
    safe_count = count - judol_count

    # 1A. Generate Direct Judol & Compromised Domains
    judol_piracy_count = int(judol_count * 0.35)
    judol_direct_count = judol_count - judol_piracy_count

    for _ in range(judol_direct_count):
        brand = random.choice(judol_brands)
        sub = random.choice(judol_subnames)
        path = random.choice(judol_paths)

        is_hacked = random.random() < 0.35
        if is_hacked:
            dom = random.choice(hacked_domains)
            url = f"https://{dom}/files/{path}-{random.randint(10, 999)}"
            title = f"{sub.upper()} {brand.title()} : Situs Slot Gacor Terpercaya Mudah Menang Maxwin JP"
            meta = f"Daftar dan login di link {path} resmi {dom}. Menangkan jackpot scatter hitam dan rtp live tertinggi hari ini."
        else:
            tld = random.choice(judol_tlds)
            prefix = random.choice(["https://www.", "https://", "http://login.", "http://vip.", "https://link."])
            url = f"{prefix}{brand}{sub}-{random.randint(1, 999)}.{tld}/{path}"
            title = f"{sub.upper()} {brand.upper()} - Link Alternatif Slot Gacor Maxwin Sensational"
            meta = f"Situs resmi {sub} {brand} penyedia permainan slot online mudah jackpot maxwin dengan provider pragmatic play terpopuler."

        signals = f"{brand} {sub.replace('-', ' ')} slot gacor maxwin rtp live deposit withdraw jackpot zeus pragmatic"
        records.append({
            "url": url,
            "title": title,
            "meta_description": meta,
            "label": "judol",
            "triggered_signals": signals
        })

    # 1B. Generate Shadow / Piracy Streaming Carrier Websites (Berisi Banner/Popunder Judol)
    piracy_hosts = [
        "172.96.184.118", "198.252.99.106", "198.252.109.80", "172.96.184.25",
        "198.252.109.66", "172.96.184.13", "172.96.184.21", "104.21.34.120",
        "layarkaca21-stream.site", "lk21-nontonmovie.online", "rebahin21-film.link",
        "dunia21-movie.vip", "indoxxi-stream.xyz", "layartancap21.online"
    ]
    piracy_titles = [
        "LK21 - Nonton Film Sub Indo Gratis & Terbaru di Layarkaca21, INDOXXI, Rebahin Online!",
        "Layarkaca21 LK21 Nonton Film Streaming Subtitle Indonesia Gratis",
        "Rebahin21 Gudang Movie LK21 Streaming Bioskop Sub Indo Terlengkap",
        "IndoXXI LK21 Rebahin Nonton Film Online Subtitle Indo Terbaru",
        "Dunia21 Layarkaca XXI Nonton Movie Streaming HD Sub Indo Gratis",
        "LK21New Nonton Streaming Film Bioskop 21 Rebahin Layartancap21"
    ]
    piracy_descs = [
        "Nonton film terbaru sub Indo gratis di Layarkaca21 (LK21), Dunia21, Rebahin, bioskop keren streaming movie terlengkap.",
        "Situs streaming film nonton movie layarkaca21 lk21 indoxxi rebahin dunia21 update setiap hari resolusi HD.",
        "Nonton streaming film bioskop cinema 21 layarkaca21 sub indo terlengkap gratis rebahin indoxxi lk21."
    ]

    for i in range(judol_piracy_count):
        host = piracy_hosts[i % len(piracy_hosts)]
        title = piracy_titles[i % len(piracy_titles)]
        meta = piracy_descs[i % len(piracy_descs)]

        is_raw_ip = is_ip_host(host)
        if is_raw_ip:
            url = f"http://{host}/" if i % 2 == 0 else f"http://{host}/movie/nonton-film-{random.randint(100, 999)}"
        else:
            url = f"https://{host}/" if i % 2 == 0 else f"https://{host}/film/{random.randint(100, 999)}"

        signals = (
            f"{'raw_ip_host_shadow_site ' if is_raw_ip else ''}"
            "judol_ad_network_scripts: profitablecpmrate.com vivodemisrentas.net vitting.org namebrain.org "
            "pirated_streaming_judol_carrier: lk21 layarkaca21 indoxxi rebahin dunia21 "
            "banner_container: idmuvi-footerbanner floating-banner "
            "banner_link_matches: jackpot slot maxwin wd live casino daftar"
        )
        records.append({
            "url": url,
            "title": title,
            "meta_description": meta,
            "label": "judol",
            "triggered_signals": signals
        })

    # 2. Generate SAFE (Proporsi: 40% Berita Judol, 60% Portal/Berita Umum)
    safe_news_judol_count = int(safe_count * 0.45)
    safe_general_count = safe_count - safe_news_judol_count

    # 2A. Negative samples: Berita jurnalistik yang membahas judol (SAFE)
    for _ in range(safe_news_judol_count):
        dom = random.choice(news_domains)
        slug = random.choice(news_judol_slugs)
        title = random.choice(news_judol_titles)
        meta = random.choice(news_judol_descs)
        rand_id = random.randint(1000000, 9999999)

        if "detik.com" in dom:
            url = f"https://{dom}/berita/d-{rand_id}/{slug}"
        elif "kompas.com" in dom:
            url = f"https://{dom}/read/2026/02/{random.randint(1, 28)}/{rand_id}/{slug}"
        elif "tempo.co" in dom:
            url = f"https://{dom}/read/{rand_id}/{slug}"
        elif "cnnindonesia.com" in dom:
            url = f"https://{dom}/nasional/{rand_id}-{random.randint(10, 99)}/{slug}"
        elif "tribunnews.com" in dom:
            url = f"https://{dom}/nasional/2026/03/{random.randint(1, 28)}/{slug}"
        else:
            url = f"https://{dom}/berita/{rand_id}/{slug}"

        signals = "berita nasional hukum polri pemkot dinsos bansos penertiban satgas sanksi kominfo"
        records.append({
            "url": url,
            "title": title,
            "meta_description": meta,
            "label": "safe",
            "triggered_signals": signals
        })

    # 2B. Portals & Berita Umum (SAFE)
    for _ in range(safe_general_count):
        base_url, base_title, base_desc, base_signals = random.choice(general_safe_portals)
        query_id = random.randint(100, 99999)
        url = f"{base_url}?page={random.randint(1, 10)}&id={query_id}"
        records.append({
            "url": url,
            "title": f"{base_title} - Halaman {random.randint(1, 30)}",
            "meta_description": base_desc,
            "label": "safe",
            "triggered_signals": base_signals
        })

    random.shuffle(records)
    return records

# ============================================
# DATA PIPELINE (CLEANING, ENRICHMENT, SAVE)
# ============================================

def process_and_save(new_records: list[dict], output_raw: str, output_clean: str):
    """Gabungkan data baru, hitung fitur numerik, bersihkan duplikat, dan simpan."""
    if not new_records:
        print("[WARN] No records to save.")
        return

    df_new = pd.DataFrame(new_records)
    for col in ["url", "title", "meta_description", "label", "triggered_signals"]:
        if col not in df_new.columns:
            df_new[col] = ""

    # Gabung dengan file RAW jika sudah ada
    if os.path.exists(output_raw):
        print(f"[INFO] Merging with existing raw dataset '{output_raw}'...")
        df_old = pd.read_csv(output_raw)
        df_merged = pd.concat([df_old, df_new], ignore_index=True)
    else:
        df_merged = df_new

    # Bersihkan duplikat
    df_merged = df_merged.drop_duplicates(subset=["url"]).reset_index(drop=True)
    df_merged = df_merged[df_merged["url"].astype(str).str.len() > 5]
    df_merged = df_merged[df_merged["label"].isin(["judol", "safe"])]

    # Simpan file raw
    df_merged[["url", "title", "meta_description", "label", "triggered_signals"]].to_csv(output_raw, index=False)
    print(f"[SUCCESS] Saved {len(df_merged)} rows to raw dataset: {output_raw}")

    # Hitung 14 fitur numerik untuk dataset clean
    df_clean = enrich_dataframe(df_merged.copy())
    df_clean.to_csv(output_clean, index=False)
    print(f"[SUCCESS] Saved clean dataset with 14 features to: {output_clean}")

    # Juga simpan salinan ke root folder jika sedang dijalankan dari subfolder
    root_clean = os.path.join("..", CLEAN_CSV) if os.path.basename(os.getcwd()) == "dataset-maker" else CLEAN_CSV
    if root_clean != output_clean:
        try:
            df_clean.to_csv(root_clean, index=False)
            print(f"[INFO] Mirrored clean dataset to root: {root_clean}")
        except Exception:
            pass

    print("\n" + "=" * 50)
    print(" DATASET DISTRIBUTION SUMMARY ")
    print("=" * 50)
    print(df_clean["label"].value_counts())
    print(f"Total Rows: {len(df_clean)}")
    print(f"Columns ({len(df_clean.columns)}): {list(df_clean.columns)}")

# ============================================
# MAIN ENTRYPOINT
# ============================================

def parse_args():
    parser = argparse.ArgumentParser(description="Web Checker Judol Dataset Maker")
    parser.add_argument("--samples", "-n", type=int, default=40, help="Jumlah sampel per request/generasi (default: 40)")
    parser.add_argument("--iterations", "-i", type=int, default=1, help="Berapa kali iterasi pemanggilan LLM (default: 1)")
    parser.add_argument("--type", "-t", choices=["balanced", "judol", "safe"], default="balanced", help="Target label generasi")
    parser.add_argument("--seed", action="store_true", help="Gunakan synthetic seed generator offline (sangat cepat & tanpa kuota API)")
    parser.add_argument("--enrich", action="store_true", help="Hanya hitung ulang 14 fitur numerik dari merged_dataset.csv yang sudah ada")
    parser.add_argument("--model", type=str, default=DEFAULT_MODEL, help=f"Nama model OpenRouter (default: {DEFAULT_MODEL})")
    parser.add_argument("--api-key", type=str, default=None, help="OpenRouter API Key (opsional, jika ingin override)")
    parser.add_argument("--train", action="store_true", help="Langsung trigger skrip train.py setelah dataset selesai dibuat")
    return parser.parse_args()


def main():
    args = parse_args()
    print("=" * 60)
    print(" WEB CHECKER JUDOL DATASET MAKER ")
    print("=" * 60)

    # Tentukan path file relatif terhadap working directory
    is_in_subdir = os.path.basename(os.getcwd()) == "dataset-maker"
    raw_path = RAW_CSV if is_in_subdir else os.path.join("dataset-maker", RAW_CSV)
    clean_path = CLEAN_CSV if is_in_subdir else os.path.join("dataset-maker", CLEAN_CSV)

    # Pastikan direktori output ada
    os.makedirs(os.path.dirname(os.path.abspath(raw_path)), exist_ok=True)

    # Mode 1: Enrich existing dataset
    if args.enrich:
        target_file = raw_path if os.path.exists(raw_path) else (RAW_CSV if os.path.exists(RAW_CSV) else None)
        if not target_file:
            print(f"[ERROR] File '{raw_path}' tidak ditemukan untuk di-enrich.")
            sys.exit(1)
        print(f"[INFO] Enriching existing dataset: {target_file}")
        df = pd.read_csv(target_file)
        process_and_save(df.to_dict(orient="records"), raw_path, clean_path)

    # Mode 2: Seed generator (Offline/Fast)
    elif args.seed:
        total_samples = args.samples * args.iterations
        records = generate_seed_dataset(count=total_samples)
        process_and_save(records, raw_path, clean_path)

    # Mode 3: LLM Generator via OpenRouter
    else:
        api_key = args.api_key or OPENROUTER_API_KEY
        if not api_key:
            print("[ERROR] OPENROUTER_API_KEY tidak ditemukan. Gunakan argumen --api-key atau jalankan dengan --seed.")
            sys.exit(1)

        client = OpenAI(
            base_url="https://openrouter.ai/api/v1",
            api_key=api_key,
        )

        all_generated = []
        for it in range(1, args.iterations + 1):
            print(f"\n--- Iterasi {it}/{args.iterations} ---")
            records = generate_with_llm(
                client=client,
                model_name=args.model,
                count=args.samples,
                target_type=args.type
            )
            print(f"[INFO] Iterasi {it} menghasilkan {len(records)} baris.")
            all_generated.extend(records)

        if not all_generated:
            print("[WARN] Tidak ada data yang berhasil di-generate dari LLM. Fallback ke seed generator...")
            all_generated = generate_seed_dataset(count=args.samples)

        process_and_save(all_generated, raw_path, clean_path)

    # Opsional: Trigger Training
    if args.train:
        print("\n" + "=" * 60)
        print(" TRIGGERING TRAINING PIPELINE ")
        print("=" * 60)
        train_script = "train.py" if os.path.exists("train.py") else os.path.join("..", "train.py")
        if os.path.exists(train_script):
            os.system(f"{sys.executable} {train_script}")
        else:
            print(f"[WARN] train.py tidak ditemukan di '{train_script}'.")


if __name__ == "__main__":
    main()