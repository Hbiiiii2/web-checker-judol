"""
TEXT PREPROCESSOR — Web Checker Judol & Banner OCR
Menyediakan praproses teks khusus Bahasa Indonesia dan penanganan obfuskasi:
1. Normalisasi Leetspeak / Homoglyph (misal: s1ot -> slot, gac0r -> gacor, m4xw1n -> maxwin)
2. Pembersihan teks dan tokenisasi
3. Daftar Stop Words komprehensif Bahasa Indonesia + Bahasa Inggris
4. Ekstraksi fitur teks yang aman tanpa target leakage
"""

import re
import string
from typing import List, Set

# ============================================================
# 1. LEETSPEAK & HOMOGLYPH NORMALIZER
# ============================================================

LEET_MAP = {
    '0': 'o',
    '1': 'i',
    '3': 'e',
    '4': 'a',
    '5': 's',
    '6': 'g',
    '7': 't',
    '8': 'b',
    '@': 'a',
    '$': 's',
    '!': 'i',
}

# Pola kata kunci judol umum yang sering diobfuskasi
KNOWN_OBFUSCATED_PATTERNS = [
    (r'\bs[1l!]0t\b', 'slot'),
    (r'\bs[1l!]ot\b', 'slot'),
    (r'\bsl0t\b', 'slot'),
    (r'\bg[a4]c0r\b', 'gacor'),
    (r'\bgac0r\b', 'gacor'),
    (r'\bm[a4]xw[1i!]n\b', 'maxwin'),
    (r'\bj[a4]ckp0t\b', 'jackpot'),
    (r'\bj[a4]ckpot\b', 'jackpot'),
    (r'\bjckp0t\b', 'jackpot'),
    (r'\bpr[a4]gm[a4]t[1i!]c\b', 'pragmatic'),
    (r'\bz[e3]u5\b', 'zeus'),
    (r'\bz[e3]us\b', 'zeus'),
    (r'\bt0g[e3]l\b', 'togel'),
    (r'\bt0t0\b', 'toto'),
    (r'\bd[e3]p0\b', 'depo'),
    (r'\bd[e3]p0s[1i!]t\b', 'deposit'),
    (r'\bw[1i!]thdr[a4]w\b', 'withdraw'),
    (r'\bsc[a4]tt[e3]r\b', 'scatter'),
    (r'\bm[a4]hj0ng\b', 'mahjong'),
    (r'\brtp\s*l[1i!]v[e3]\b', 'rtp live'),
]

def normalize_leetspeak(text: str) -> str:
    """
    Normalisasi kata-kata leetspeak/homoglyph yang sengaja disamarkan.
    Contoh: 's1ot gac0r m4xw1n' -> 'slot gacor maxwin'
    """
    if not text:
        return ""
    
    t = text.lower()
    
    # 1. Terapkan penggantian pola spesifik yang paling sering digunakan
    for pattern, replacement in KNOWN_OBFUSCATED_PATTERNS:
        t = re.sub(pattern, replacement, t)
        
    # 2. Untuk token alfanumerik campuran (misal: 'sl0t', 'd3p0', 'w1n'),
    # ganti angka dengan huruf pengganti leetspeak jika dikelilingi huruf
    def replace_leet_chars(match):
        token = match.group(0)
        # Jika token sepenuhnya angka (misal tahun '2026' atau '100'), biarkan
        if token.isdigit():
            return token
        # Jika mengandung huruf dan angka, lakukan translasi leet
        translated = []
        for ch in token:
            if ch in LEET_MAP:
                translated.append(LEET_MAP[ch])
            else:
                translated.append(ch)
        return "".join(translated)

    t = re.sub(r'[a-zA-Z0-9@$!]+', replace_leet_chars, t)
    return t


# ============================================================
# 2. STOPWORDS COMPREHENSIVE (INDONESIA & INGGRIS)
# ============================================================

INDONESIAN_STOPWORDS = {
    "ada", "adalah", "adanya", "adapun", "agak", "agar", "akan", "akankah", "akhir",
    "akhiri", "akhirnya", "aku", "akulah", "amat", "amatlah", "anda", "andalah",
    "antar", "antara", "antaranya", "apa", "apaan", "apabila", "apakah", "apalagi",
    "apatah", "artinya", "asal", "asalkan", "atas", "atau", "ataukah", "ataupun",
    "awal", "awalnya", "bagai", "bagaikan", "bagaimana", "bagaimanakah", "bagaimanapun",
    "bagi", "bagian", "bahkan", "bahwa", "bahwasanya", "baik", "bakalan", "balik",
    "banyak", "bapak", "barangkali", "baru", "bawah", "beberapa", "begini", "beginian",
    "beginikah", "beginilah", "begitu", "begitukah", "begitulah", "begitupun", "bekerja",
    "belakang", "belakangan", "belum", "belumlah", "benar", "benarkah", "benarlah",
    "berada", "berakhir", "berakhirlah", "berakhirnya", "berapa", "berapakah",
    "berapalah", "berapapun", "berarti", "berawal", "berbagai", "berdatangan",
    "beri", "berikan", "berikut", "berikutnya", "berjumlah", "berkala", "berkali-kali",
    "berkata", "berkehendak", "berkeinginan", "berkenaan", "berlainan", "berlalu",
    "berlangsung", "berlebihan", "bermacam", "bermacam-macam", "bermaksud", "bermula",
    "bersama", "bersama-sama", "bersiap", "bersiap-siap", "bertanya", "bertanya-tanya",
    "berturut", "berturut-turut", "bertutur", "berujar", "berupa", "besar", "betul",
    "betulkah", "biasa", "biasanya", "bila", "bilakah", "bisa", "bisakah", "boleh",
    "bolehkah", "bolehlah", "buat", "bukan", "bukankah", "bukanlah", "bukannya",
    "cuma", "percuma", "dahulu", "dalam", "dan", "dapat", "dari", "daripada",
    "dekat", "demi", "demikian", "demikianlah", "dengan", "depan", "di", "dia",
    "dialah", "dini", "diri", "dirinya", "disebut", "disebutkan", "disebutkannya",
    "disini", "disinilah", "ditambahkan", "ditandaskan", "ditegaskan", "diberi",
    "diberikan", "diberikannya", "dibuat", "dibuatnya", "didapat", "didatangkan",
    "digunakan", "diibaratkan", "diibaratkannya", "diingat", "diingatkan", "diinginkan",
    "dijawab", "dijelaskan", "dijelaskannya", "dikarenakan", "dikatakan", "dikatakannya",
    "dikerjakan", "diketahui", "diketahuinya", "dikira", "dilakukan", "dilalui",
    "dilihat", "dimaksud", "dimaksudkan", "dimaksudkannya", "dimaksudnya", "diminta",
    "dimintai", "dimisalkan", "dimulai", "dimulailah", "dimulainya", "dimungkinkan",
    "dipastikan", "diperbuat", "diperbuatnya", "dipergunakan", "diperkirakan",
    "diperlihatkan", "diperlukan", "diperlukannya", "dipersoalkan", "dipertanyakan",
    "dipunyai", "dirasa", "dirasakan", "disebut", "disebutkannya", "disebabkan",
    "dong", "dulu", "empat", "enggak", "enggaknya", "entah", "entahlah", "guna",
    "gunakan", "hal", "hampir", "hanya", "hanyalah", "harus", "haruslah", "harusnya",
    "hendak", "hendaklah", "hendaknya", "hingga", "ia", "ialah", "ibarat", "ibaratkan",
    "ibaratnya", "ibu", "ikut", "ingat", "ingat-ingat", "ingin", "inginkah", "inginkan",
    "ini", "inikah", "inilah", "itu", "itukah", "itulah", "jadi", "jadilah", "jadinya",
    "jangan", "jangankan", "janganlah", "jauh", "jawab", "jawaban", "jawabnya",
    "jelas", "jelaskan", "jelaslah", "jelasnya", "jika", "jikalau", "juga", "jumlah",
    "jumlahnya", "justru", "kala", "kalau", "kalaulah", "kalaupun", "kalian", "kami",
    "kamilah", "kamu", "kamulah", "kan", "kapan", "kapankah", "kapanpun", "karena",
    "karenanya", "kasus", "kata", "katakan", "katakanlah", "katanya", "ke", "keadaan",
    "kebetulan", "kecil", "kedua", "keduanya", "keinginan", "kelamaan", "kelihatan",
    "kelihatannya", "kelima", "keluar", "kembali", "kemudian", "kemungkinan",
    "kemungkinannya", "kenapa", "kepada", "kepadanya", "kesampaian", "keseluruhan",
    "keseluruhannya", "keterlaluan", "ketika", "khususnya", "kini", "kinilah",
    "kira", "kira-kira", "kiranya", "kita", "kitalah", "kurang", "lagi", "lagian",
    "lah", "lain", "lainnya", "lalu", "lama", "lamanya", "lanjut", "lanjutnya",
    "lebih", "lewat", "lima", "luar", "macam", "maka", "makanya", "makin", "malah",
    "malahan", "mampu", "mampukah", "mana", "manakala", "manalagi", "maupun",
    "melainkan", "melakukan", "melalui", "melihat", "melihatnya", "memang",
    "memastikan", "memberi", "memberikan", "membuat", "memerlukan", "memihak",
    "meminta", "memintakan", "memisalkan", "memperbuat", "mempergunakan",
    "memperkirakan", "memperlihatkan", "mempersiapkan", "mempersoalkan", "mempertanyakan",
    "mempunyai", "memulai", "memungkinkan", "menaiki", "menandaskan", "menanti",
    "menanti-nanti", "menantikan", "menanya", "menanyai", "menanyakan", "mendapat",
    "mendapatkan", "mendatang", "mendatangi", "mendatangkan", "menegaskan",
    "mengakhiri", "mengapa", "mengatakan", "mengatakannya", "mengenai", "mengerjakan",
    "mengetahui", "menggunakan", "menghendaki", "mengibaratkan", "mengibaratkannya",
    "mengingat", "mengingatkan", "menginginkan", "mengira", "mengucapkan", "mengucapkannya",
    "mengungkapkan", "menjadi", "menjawab", "menjelaskan", "menuju", "menunjuk",
    "menunjuki", "menunjukkan", "menunjuknya", "menurut", "menurutnya", "menyampaikan",
    "menyangkut", "menyatakan", "menyebutkan", "menyeluruh", "menyiapkan", "merasa",
    "mereka", "merekalah", "merupakan", "meski", "meskipun", "meyakini", "meyakinkan",
    "minta", "mirip", "misal", "misalkan", "misalnya", "mula", "mulai", "mulailah",
    "mulanya", "mungkin", "mungkinkah", "nah", "naik", "namun", "nanti", "nantinya",
    "nyaris", "nyatanya", "olah", "oleh", "olehnya", "orang", "pada", "padahal",
    "padanya", "pak", "paling", "panjang", "pantas", "para", "pasti", "pastilah",
    "penting", "pentingnya", "per", "percuma", "perlu", "perlukah", "perlunya",
    "pernah", "persoalan", "pertama", "pertama-tama", "pertanyaan", "pertanyakan",
    "pihak", "pihaknya", "pula", "pun", "punya", "rasa", "rasanya", "rata", "rupanya",
    "saat", "saatnya", "saja", "sajalah", "saling", "sama", "sama-sama", "sambil",
    "sampai", "sampai-sampai", "sampaikan", "sana", "sangat", "sangatlah", "satu",
    "saya", "sayalah", "se", "sebab", "sebabnya", "sebagai", "sebagaimana", "sebagainya",
    "sebagian", "sebaik", "sebaik-baiknya", "sebaiknya", "sebaliknya", "sebanyak",
    "sebegini", "sebegitu", "sebelum", "sebelumnya", "sebenarnya", "seberapa",
    "sebesar", "sebetulnya", "sebisanya", "sebuah", "sebut", "sebutlah", "sebutnya",
    "secara", "secukupnya", "sedang", "sedangkan", "sedemikian", "sedikit", "sedikitnya",
    "seenaknya", "segala", "segalanya", "segera", "seharusnya", "sehingga", "seingat",
    "sejak", "sejauh", "sejenak", "sejumlah", "sekadar", "sekadarnya", "sekali",
    "sekalian", "sekaligus", "sekalipun", "sekarang", "sekaranglah", "sekecil",
    "seketika", "sekiranya", "sekitar", "sekitarnya", "sekurang-kurangnya",
    "sekurangnya", "sela", "selain", "selalu", "selama", "selama-lamanya", "selamanya",
    "selanjutnya", "seluruh", "seluruhnya", "semacam", "semakin", "semampu",
    "semampunya", "semasa", "semasih", "semata", "semata-mata", "semaunya", "sementara",
    "semisal", "semisalnya", "sempat", "semua", "semuanya", "semula", "sendiri",
    "sendirian", "sendirinya", "seolah", "seolah-olah", "seorang", "sepanjang",
    "sepantasnya", "sepantasnyalah", "seperlunya", "seperti", "sepertinya", "sepihak",
    "sering", "seringnya", "serta", "serupa", "sesaat", "sesama", "sesampai", "sesegera",
    "sesekali", "seseorang", "sesuatu", "sesuatunya", "sesudah", "sesudahnya", "setelah",
    "setempat", "setengah", "seterusnya", "setiap", "setiba", "setibanya", "setidak-tidaknya",
    "setidaknya", "setinggi", "seusai", "sewaktu", "siap", "siapa", "siapakah", "siapapun",
    "sini", "sinilah", "suatu", "sudah", "sudahkah", "sudahlah", "supaya", "tadi", "tadinya",
    "tahu", "tahun", "tak", "tambah", "tambahnya", "tampak", "tampaknya", "tandas", "tandasnya",
    "tanpa", "tanya", "tanyakan", "tanyanya", "tapi", "tegas", "tegasnya", "telah", "tempat",
    "tengah", "tentang", "tentu", "tentulah", "tentunya", "tepat", "terakhir", "terasa",
    "terbanyak", "terdahulu", "terdapat", "terdiri", "terhadap", "terhadapnya", "teringat",
    "teringat-ingat", "terjadi", "terjadilah", "terjadinya", "terkira", "terlalu",
    "terlebih", "terlihat", "termasuk", "ternyata", "tersampaikan", "tersebut",
    "tersebutlah", "tertentu", "tertuju", "terus", "terutama", "tetap", "tetapi",
    "tiap", "tiba", "tiba-tiba", "tidak", "tidakkah", "tidaklah", "tidaknya", "toh",
    "tunjuk", "turut", "tutur", "tuturnya", "ucap", "ucapnya", "ujar", "ujarnya", "umum",
    "umumnya", "ungkap", "ungkapnya", "untuk", "usah", "usai", "waduh", "wah", "wahai",
    "waktunya", "walau", "walaupun", "wong", "yaitu", "yakin", "yakni", "yang",
    # Kata web/artefak yang sering muncul
    "page", "read", "index", "php", "html", "htm", "com", "net", "org", "co", "id",
    "www", "http", "https"
}

ENGLISH_STOPWORDS = {
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and", "any",
    "are", "aren't", "as", "at", "be", "because", "been", "before", "being", "below",
    "between", "both", "but", "by", "can't", "cannot", "could", "couldn't", "did",
    "didn't", "do", "does", "doesn't", "doing", "don't", "down", "during", "each",
    "few", "for", "from", "further", "had", "hadn't", "has", "hasn't", "have", "haven't",
    "having", "he", "he'd", "he'll", "he's", "her", "here", "here's", "hers", "herself",
    "him", "himself", "his", "how", "how's", "i", "i'd", "i'll", "i'm", "i've", "if",
    "in", "into", "is", "isn't", "it", "it's", "its", "itself", "let's", "me", "more",
    "most", "mustn't", "my", "myself", "no", "nor", "not", "of", "off", "on", "once",
    "only", "or", "other", "ought", "our", "ours", "ourselves", "out", "over", "own",
    "same", "shan't", "she", "she'd", "she'll", "she's", "should", "shouldn't", "so",
    "some", "such", "than", "that", "that's", "the", "their", "theirs", "them",
    "themselves", "then", "there", "there's", "these", "they", "they'd", "they'll",
    "they're", "they've", "this", "those", "through", "to", "too", "under", "until",
    "up", "very", "was", "wasn't", "we", "we'd", "we'll", "we're", "we've", "were",
    "weren't", "what", "what's", "when", "when's", "where", "where's", "which", "while",
    "who", "who's", "whom", "why", "why's", "with", "won't", "would", "wouldn't", "you",
    "you'd", "you'll", "you're", "you've", "your", "yours", "yourself", "yourselves"
}

ALL_STOPWORDS = sorted(list(INDONESIAN_STOPWORDS.union(ENGLISH_STOPWORDS)))

# ============================================================
# 3. TEXT CLEANING PIPELINES
# ============================================================

def clean_text_general(text: str, apply_leetspeak: bool = True) -> str:
    """
    Pembersihan teks standar untuk URL path, judul, meta, dan teks OCR:
    - Lowercase
    - Normalisasi leetspeak (opsional)
    - Hapus karakter selain huruf dan angka
    - Normalisasi multi-spasi
    """
    if not text:
        return ""
    
    t = str(text).lower()
    
    if apply_leetspeak:
        t = normalize_leetspeak(t)
        
    # Ganti simbol pemisah URL dengan spasi agar token terpisah rapi
    t = re.sub(r'[/_.:\-?=&+]', ' ', t)
    
    # Hapus karakter aneh
    t = re.sub(r'[^a-z0-9\s]', ' ', t)
    
    # Normalisasi spasi
    t = re.sub(r'\s+', ' ', t).strip()
    return t

def extract_url_tokens(url: str) -> str:
    """Ekstrak token kata dari URL secara bersih (path, subdomain, slug)."""
    if not url:
        return ""
    try:
        from urllib.parse import urlparse
        p = urlparse(str(url))
        raw = f"{p.netloc} {p.path} {p.query}"
    except Exception:
        raw = str(url)
    return clean_text_general(raw, apply_leetspeak=True)
