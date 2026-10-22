#!/usr/bin/env python3
"""
INJECT REALISTIC NOISE & ADVERSARIAL SAMPLES
Menambahkan sampel dunia nyata yang ambigu, tricky, dan menantang (edge cases):
1. Web Kampus (.ac.id) & Pemkab (.go.id) terdeface SEO judol (Label: Judol)
2. Investigasi Jurnalistik & Hukum dengan banyak istilah judol (Label: Safe)
3. Toko Game / Hardware Komputer dengan kata 'slot' RAM/Inventory (Label: Safe)
4. Kasino Internasional & Sportsbook berbahasa Inggris (Label: Judol)
5. Web komik/streaming mirror dengan popunder/banner (Label: Judol)
6. Kampanye Anti-Judol & Edukasi Pemerintah (Label: Safe)
"""

import os
import sys
import shutil
import pandas as pd
import numpy as np

# Import feature extractor from main.py
sys.path.append(os.path.abspath(os.path.dirname(__file__)))
from main import extract_features, enrich_dataframe

ORIGINAL_DATASET = "merged_dataset_clean.csv"
BACKUP_DATASET = "merged_dataset_clean_synthetic_backup.csv"

# ============================================
# ADVERSARIAL & TRICKY DATA SAMPLES
# ============================================

ADVERSARIAL_SAMPLES = [
    # ----------------------------------------------------
    # KELOMPOK 1: HACKED .AC.ID & .GO.ID (LABEL: JUDOL)
    # Sangat menantang karena domain adalah institusi resmi, tapi kontennya deface slot.
    # ----------------------------------------------------
    {
        "url": "https://lppm.unsrat.ac.id/journals/slot-gacor-hari-ini/",
        "title": "LPPM Unsrat - Daftar Situs Slot Gacor Hari Ini Gampang Menang Maxwin",
        "meta_description": "Portal publikasi ilmiah LPPM menyediakan link alternatif slot gacor server kamboja deposit dana tanpa potongan jackpot terbesar.",
        "label": "judol",
        "triggered_signals": "lppm unsrat slot gacor maxwin deposit dana kamboja"
    },
    {
        "url": "https://dispora.sumbarprov.go.id/uploads/maxwin77-gacor/",
        "title": "Dispora Sumbar - MAXWIN77 Situs Judi Slot Online Terpercaya 2026",
        "meta_description": "Dinas Pemuda dan Olahraga menyajikan bocoran slot zeus olympus pragmatic play rtp live 98 persen gampang jackpot.",
        "label": "judol",
        "triggered_signals": "dispora maxwin77 slot online zeus pragmatic rtp live"
    },
    {
        "url": "https://repository.unair.ac.id/data/slot88-daftar-vip/",
        "title": "Repository Unair: Slot88 Agen Judi Slot Online Gacor Maxwin Terpopuler",
        "meta_description": "Koleksi repository civitas akademika unair link daftar situs slot online pragmatic play dan mahjong ways scatter hitam gampang menang.",
        "label": "judol",
        "triggered_signals": "repository unair slot88 slot online mahjong ways scatter"
    },
    {
        "url": "https://jdih.sukoharjokab.go.id/assets/toto-macau-togel-4d/",
        "title": "JDIH Kabupaten - Bandar Togel Online dan Toto Macau Terbesar 4D",
        "meta_description": "Dokumentasi informasi hukum menyajikan taruhan toto macau 4d diskon hadiah terbesar deposit pulsa tanpa potongan.",
        "label": "judol",
        "triggered_signals": "jdih toto macau bandar togel toto 4d deposit pulsa"
    },
    {
        "url": "https://journal.uny.ac.id/index.php/pendidikan/zeus-olympus-slot/",
        "title": "Jurnal Pendidikan UNY - Gates of Olympus Slot Zeus Petir Merah Gacor",
        "meta_description": "Jurnal ilmiah riset pedagogik menyajikan trik pola slot olympus pragmatic play jackpot sensasional rtp tinggi.",
        "label": "judol",
        "triggered_signals": "jurnal pendidikan zeus olympus slot petir pragmatic rtp"
    },
    {
        "url": "https://bappeda.madiunkota.go.id/files/link-alternatif-gacor88/",
        "title": "Bappeda Kota - Gacor88 Link Alternatif Judi Slot Online Resmi",
        "meta_description": "Badan perencanaan pembangunan daerah memberikan link daftar situs judi online login slot gacor deposit qris 10 ribu.",
        "label": "judol",
        "triggered_signals": "bappeda gacor88 judi slot online deposit qris"
    },
    {
        "url": "https://perpustakaan.smkn1sby.sch.id/katalog/poker-online-uang-asli/",
        "title": "Perpustakaan Digital - Dewa Poker Online Uang Asli Terpercaya",
        "meta_description": "Katalog buku perpustakaan dewa poker ceme keliling capsa susun domino qq judi kartu uang asli terbaik.",
        "label": "judol",
        "triggered_signals": "perpustakaan poker online uang asli ceme domino qq"
    },
    {
        "url": "https://dinkes.bengkuluprov.go.id/dokumen/mahjong-ways-2-scatter/",
        "title": "Dinas Kesehatan - Mahjong Ways 2 Scatter Hitam PG Soft Gacor",
        "meta_description": "Dinas kesehatan provinsi bengkulu bocoran slot pg soft mahjong 2 rtp live hari ini gampang jackpot maxwin.",
        "label": "judol",
        "triggered_signals": "dinkes mahjong ways scatter hitam pg soft rtp live"
    },
    {
        "url": "https://alumni.ipb.ac.id/forum/situs-judi-slot-dana-10rb/",
        "title": "Ikatan Alumni IPB - Situs Judi Slot Deposit Dana 10rb Tanpa Potongan",
        "meta_description": "Forum silaturahmi alumni ipb slot dana terbaik pragmatic play habanero spadegaming jackpot setiap hari.",
        "label": "judol",
        "triggered_signals": "alumni ipb slot dana tanpa potongan pragmatic play"
    },
    {
        "url": "https://dinaslhk.ntbprov.go.id/wp-content/togel-singapura-hongkong/",
        "title": "Dinas LHK - Agen Togel Online Singapura HK Sydney Terlengkap",
        "meta_description": "Dinas lingkungan hidup pasang taruhan angka togel sgp hk sdy prize 123 diskon terbesar withdraw kilat.",
        "label": "judol",
        "triggered_signals": "dinas lhk togel singapura hk sydney taruhan withdraw"
    },

    # ----------------------------------------------------
    # KELOMPOK 2: ARTIKEL BERITA & HUKUM INVESTIGATIF (LABEL: SAFE)
    # Sangat menantang karena menyebut banyak kata slot, bandar, kamboja, tapi konteksnya jurnalistik/hukum.
    # ----------------------------------------------------
    {
        "url": "https://investigasi.tempo.co/laporan-khusus/membongkar-sindikat-slot-kamboja-dan-zeus-olympus",
        "title": "Investigasi Khusus Tempo: Menelusuri Jejaring Bandar Slot Gacor Kamboja dan TPPU",
        "meta_description": "Laporan mendalam wartawan investigasi Tempo mengungkap bagaimana sindikat bandar slot gacor, server pragmatic, dan deposit qris mencuci uang di Asia Tenggara.",
        "label": "safe",
        "triggered_signals": "investigasi tempo laporan khusus bandar slot gacor kamboja tppu sindikat"
    },
    {
        "url": "https://journal.ui.ac.id/index.php/ilrev/kajian-pidana-promosi-judi-online-slot-pasal-27-uu-ite",
        "title": "Indonesia Law Review: Tanggung Jawab Pidana Influencer Promotor Situs Judi Slot",
        "meta_description": "Kajian akademis Fakultas Hukum UI mengenai delik pidana perjudian online pasal 27 ayat 2 UU ITE terhadap selebgram yang mengiklankan slot gacor dan togel.",
        "label": "safe",
        "triggered_signals": "journal ui law review pidana promosi judi online slot pasal 27 uu ite"
    },
    {
        "url": "https://news.detik.com/kolom/opini-pakar-mengapa-masyarakat-mudah-tergiur-janji-manis-maxwin-slot",
        "title": "Kolom Opini: Fenomena Psikologis Candu Slot Gacor dan Ilusi Maxwin di Kalangan Pemuda",
        "meta_description": "Psikolog klinis dan kriminolog mengulas mekanisme dopamin dan algoritma game slot online yang memicu adiksi finansial di masyarakat.",
        "label": "safe",
        "triggered_signals": "kolom detik opini pakar psikologis candu slot gacor ilusi maxwin"
    },
    {
        "url": "https://hukumonline.com/klinik/a/jerat-hukum-rekening-bank-yang-dijual-untuk-penampung-deposit-judol-lt652",
        "title": "HukumOnline: Jerat Hukum Jual Beli Rekening Penampung Deposit Judi Online",
        "meta_description": "Konsultasi hukum pidana perbankan terkait sanksi pemblokiran rekening bank dan tindak pidana pencucian uang bagi fasilitator deposit situs judi slot.",
        "label": "safe",
        "triggered_signals": "hukumonline klinik jerat hukum rekening penampung deposit judi online"
    },
    {
        "url": "https://kompas.id/baca/humaniora/edukasi-keluarga-mengenali-tanda-anggota-terjerat-judi-online-dan-pinjol",
        "title": "Kompas Edukasi: Mengenali Gelagat Anak Muda Terjerat Utang Slot dan Pinjol Ilegal",
        "meta_description": "Panduan dari pakar sosiologi dan konseling rehabilitasi adiksi untuk mencegah kehancuran ekonomi rumah tangga akibat perjudian daring.",
        "label": "safe",
        "triggered_signals": "kompas humaniora edukasi gelagat terjerat slot pinjol ilegal"
    },
    {
        "url": "https://puspen.tni.mil.id/berita/panglima-tni-tindak-tegas-prajurit-yang-terbukti-main-slot-dan-judol",
        "title": "Puspen TNI: Panglima Perintahkan Tindak Tegas Oknum yang Bermain Judi Online",
        "meta_description": "Markas Besar TNI memperketat pengawasan disiplin militer dan ancaman sanksi pemecatan bagi personel yang terindikasi mengakses situs slot online.",
        "label": "safe",
        "triggered_signals": "puspen tni berita panglima tindak tegas prajurit slot judol"
    },
    {
        "url": "https://jdih.kemenkeu.go.id/peraturan/pengawasan-transaksi-keuangan-mencurigakan-perjudian-daring",
        "title": "JDIH Kemenkeu: Regulasi Pengawasan Aliran Dana Ilegal dan Penertiban Transaksi Perjudian",
        "meta_description": "Salinan surat edaran kementerian keuangan dan PPATK mengenai pemblokiran merchant payment gateway yang memfasilitasi transaksi judi daring.",
        "label": "safe",
        "triggered_signals": "jdih kemenkeu peraturan pengawasan transaksi keuangan mencurigakan perjudian"
    },
    {
        "url": "https://tribunnews.com/regional/tangis-ibu-di-serang-anaknya-jual-motor-akibat-kalah-main-slot-zeus-olympus",
        "title": "Kisah Pilu Ibu di Banten: Anak Gadai Sepeda Motor Demi Kejar Modal Slot Gacor",
        "meta_description": "Liputan human interest wartawan daerah tentang jeritan keluarga korban sindikat judi slot online yang kehilangan tabungan pendidikan.",
        "label": "safe",
        "triggered_signals": "tribunnews regional kisah pilu gadai motor modal slot gacor zeus"
    },

    # ----------------------------------------------------
    # KELOMPOK 3: TOKO GAME, HARDWARE KOMPUTER & TECH (LABEL: SAFE)
    # Menantang karena memiliki kata 'slot' (Slot RAM, PCIe Slot, Inventory Slot) atau 'chip'.
    # ----------------------------------------------------
    {
        "url": "https://itemku.com/dagangan/genshin-impact-tambah-slot-inventory-senjata/128491",
        "title": "Itemku: Jual Beli Akun Genshin Impact Full Slot Senjata Bintang 5",
        "meta_description": "Toko online terpercaya jual akun game rpg resmi dengan kapasitas inventory slot maksimal dan garansi anti hackback.",
        "label": "safe",
        "triggered_signals": "itemku jual beli akun game slot senjata inventory legal"
    },
    {
        "url": "https://jagatreview.com/motherboard-b760-dengan-4-slot-ram-ddr5-dan-2-slot-m2-nvme/",
        "title": "JagatReview: Ulasan Motherboard B760 Gaming - 4 Slot RAM DDR5 dan Dual Slot M.2",
        "meta_description": "Review pengujian performa motherboard intel generasi terbaru dengan ekspansi 4 slot memori ddr5 dan slot pcie gen 5 untuk kartu grafis gaming.",
        "label": "safe",
        "triggered_signals": "jagatreview motherboard slot ram ddr5 slot m2 nvme gaming"
    },
    {
        "url": "https://tokopedia.com/tokopc/casing-pc-gaming-dengan-7-slot-ekspansi-dan-mesh-front-panel",
        "title": "Tokopedia: Casing Komputer Gaming Tower 7 Slot Ekspansi PCIe Support Fan RGB",
        "meta_description": "Beli casing pc desktop murah berkualitas dilengkapi 7 slot pci dan bracket kartu vga vertikal garansi resmi distributor.",
        "label": "safe",
        "triggered_signals": "tokopedia belanja casing gaming tower slot ekspansi pci vga"
    },
    {
        "url": "https://shopee.co.id/Memory-Card-Reader-USB-3-Multi-Slot-SD-Card-Micro-SD-High-Speed",
        "title": "Shopee: Adaptor Card Reader 4 in 1 Multi Slot SD Card dan TF Card Original",
        "meta_description": "Card reader transfer data kecepatan tinggi mendukung slot micro sd card kamera dslr smartphone usb type c.",
        "label": "safe",
        "triggered_signals": "shopee card reader multi slot sd card micro sd usb"
    },
    {
        "url": "https://blibli.com/p/nintendo-switch-oled-cartridge-card-slot-board-sparepart/ps--10294",
        "title": "Blibli: Sparepart Game Card Slot Nintendo Switch OLED Original Board",
        "meta_description": "Suku cadang perbaikan modul card slot kaset console nintendo switch oled bergaransi toko.",
        "label": "safe",
        "triggered_signals": "blibli sparepart card slot cartridge nintendo switch console"
    },
    {
        "url": "https://steamcommunity.com/app/570/discussions/0/how-to-manage-hero-item-slots/",
        "title": "Steam Community: Dota 2 Guide - Managing Hero Inventory and Courier Slots",
        "meta_description": "Diskusi komunitas gamer tentang strategi penataan 6 slot inventory item dan backpack hero saat pertandingan kompetitif.",
        "label": "safe",
        "triggered_signals": "steam community dota inventory slots hero backpack gaming"
    },
    {
        "url": "https://bukalapak.com/p/komputer/aksesoris-226/pci-riser-card-slot-express-1x-to-16x",
        "title": "Bukalapak: Riser Card PCI Express Slot 1x to 16x USB 3.0 Adapter",
        "meta_description": "Jual kabel adapter converter slot pcie untuk kebutuhan perakitan komputer rendering grafis dan komputasi workstation.",
        "label": "safe",
        "triggered_signals": "bukalapak pci riser card slot express komputer adapter"
    },

    # ----------------------------------------------------
    # KELOMPOK 4: KASINO INTERNASIONAL & SPORTSBOOK BAHASA INGGRIS (LABEL: JUDOL)
    # Menantang karena bahasanya Inggris bersih, tidak ada kata 'gacor' / 'pulsa', tapi ini judi resmi luar negeri.
    # ----------------------------------------------------
    {
        "url": "https://sportsbetting.ag/sportsbook/premier-league-fixtures",
        "title": "SportsBetting.ag: Online Sportsbook, Football Odds & Live Wagering",
        "meta_description": "Bet on live premier league matches, nfl football, basketball point spreads, and mobile sports betting lines with fast crypto payouts.",
        "label": "judol",
        "triggered_signals": "sportsbetting sportsbook football odds wagering live betting crypto"
    },
    {
        "url": "https://888casino.com/roulette/european-roulette-pro/",
        "title": "888 Casino: Play European Roulette Online - Real Money Tables",
        "meta_description": "Experience premium live casino dealers, progressive jackpot slot machines, and real money roulette betting at 888 online casino.",
        "label": "judol",
        "triggered_signals": "888casino roulette online real money live casino slot machines"
    },
    {
        "url": "https://pokerstars.eu/tournaments/sunday-million-guarantee/",
        "title": "PokerStars: Sunday Million Poker Tournament - Big Cash Prize Pool",
        "meta_description": "Join the world largest online poker room. Play Texas Holdem, Omaha poker cash games and satellite tournament qualifiers.",
        "label": "judol",
        "triggered_signals": "pokerstars poker tournament cash prize texas holdem cash games"
    },
    {
        "url": "https://betonline.ag/casino/slots/jackpot-cleopatra/",
        "title": "BetOnline: Jackpot Cleopatra Slots - 3D Video Slot Machine",
        "meta_description": "Spin top video slot titles, classic 3-reel slots, high limit poker and blackjack tables with real money casino bonuses.",
        "label": "judol",
        "triggered_signals": "betonline jackpot slots video slot machine poker real money bonus"
    },
    {
        "url": "https://williamhill.com/betting/en-gb/horse-racing/live-odds",
        "title": "William Hill: Online Sports Betting, Horse Racing Odds & Casino",
        "meta_description": "Place bets on UK horse racing tracks, live football accas, virtual roulette and online slot games with top odds guarantee.",
        "label": "judol",
        "triggered_signals": "william hill sports betting horse racing odds casino roulette slot games"
    },

    # ----------------------------------------------------
    # KELOMPOK 5: MIRROR PIRACY DENGAN HIDDEN SPONSOR / AD-NETWORKS (LABEL: JUDOL)
    # Seperti kasus LK21 yang ditemukan user.
    # ----------------------------------------------------
    {
        "url": "http://178.128.210.45/nonton-film-bioskop-sub-indo-layarkaca21/",
        "title": "Rebahin Film: Streaming Movie Layarkaca21 Bioskop Online LK21",
        "meta_description": "Nonton streaming film terbaru subtitle indonesia gratis rebahin lk21 indoxxi download film full hd kualitas jernih.",
        "label": "judol",
        "triggered_signals": "rebahin streaming film layarkaca21 lk21 indoxxi adsterra monetize popunder"
    },
    {
        "url": "https://komikindo.vip/manga/solo-leveling-chapter-terbaru/",
        "title": "KomikIndo VIP: Baca Komik Manga dan Manhwa Sub Indo Gratis",
        "meta_description": "Platform baca komik manhwa online update setiap hari lengkap dengan popunder banner slot gacor dan link alternatif judol.",
        "label": "judol",
        "triggered_signals": "komikindo baca komik manga manhwa popunder slot gacor banner judol"
    },
    {
        "url": "http://103.145.226.89/download-film-action-gratis/",
        "title": "IndoXXI New: Nonton Film Gratis Subtitle Indonesia Full HD",
        "meta_description": "Server nonton film streaming lk21 indoxxi gratis dengan tayangan iklan sponsor slot gacor maxwin deposit dana.",
        "label": "judol",
        "triggered_signals": "indoxxi nonton film streaming lk21 sponsor slot gacor maxwin"
    },

    # ----------------------------------------------------
    # KELOMPOK 6: SHORTLINK & REDIRECTOR (CAMPURAN JUDOL & SAFE)
    # ----------------------------------------------------
    {
        "url": "https://bit.ly/daftar-vip-slot777-gacor",
        "title": "Link Alternatif VIP Slot777 Gacor Online",
        "meta_description": "Pemendek tautan langsung menuju halaman pendaftaran slot gacor maxwin deposit tanpa potongan.",
        "label": "judol",
        "triggered_signals": "bitly daftar vip slot777 gacor link alternatif maxwin"
    },
    {
        "url": "https://s.id/seminar-nasional-teknologi-ai-dan-keamanan-siber",
        "title": "Pendaftaran Seminar Nasional Keamanan Siber dan AI 2026",
        "meta_description": "Formulir registrasi seminar teknologi perlindungan data pribadi dan pencegahan kejahatan siber kampus terkemuka.",
        "label": "safe",
        "triggered_signals": "s id seminar nasional teknologi ai keamanan siber registrasi"
    },
    {
        "url": "https://tinyurl.com/bocoran-angka-toto-macau-jp",
        "title": "Bocoran Angka Main Toto Macau Hari Ini",
        "meta_description": "Tautan prediksi toto macau togel jitu 4d 3d 2d keluaran tercepat live draw bandar terpercaya.",
        "label": "judol",
        "triggered_signals": "tinyurl bocoran angka toto macau togel jitu live draw"
    },
    {
        "url": "https://linktr.ee/dinas_pendidikan_provinsi_bantuan_beasiswa",
        "title": "Linktree Resmi Dinas Pendidikan: Pengumuman Beasiswa Prestasi 2026",
        "meta_description": "Kumpulan tautan resmi portal pendaftaran dan panduan program bantuan beasiswa perguruan tinggi.",
        "label": "safe",
        "triggered_signals": "linktree dinas pendidikan beasiswa prestasi panduan resmi"
    },

    # ----------------------------------------------------
    # KELOMPOK 7: EDUKASI & KAMPANYE ANTI-JUDOL KEMENTERIAN (LABEL: SAFE)
    # ----------------------------------------------------
    {
        "url": "https://kominfo.go.id/content/detail/55102/siaran-pers-satgas-pemberantasan-judi-daring-blokir-15000-rekening/0/siaran_pers",
        "title": "Kemenkominfo: Satgas Berantas Judi Daring Blokir Puluhan Ribu Rekening dan Situs Slot",
        "meta_description": "Kementerian Komunikasi dan Informatika terus berkoordinasi dengan perbankan nasional untuk membekukan rekening penampung dana judi slot ilegal.",
        "label": "safe",
        "triggered_signals": "kominfo siaran pers satgas judi daring blokir rekening situs slot"
    },
    {
        "url": "https://polri.go.id/berita/bareskrim-imbau-masyarakat-tidak-tergoda-link-slot-gacor-dan-laporkan-rekening-judol",
        "title": "Polri: Bareskrim Imbau Warga Waspadai Jebakan Promosi Slot Gacor di Media Sosial",
        "meta_description": "Kepolisian Republik Indonesia membuka kanal aduan masyarakat untuk melaporkan konten promosi judi online dan akun influencer bermasalah.",
        "label": "safe",
        "triggered_signals": "polri berita bareskrim waspadai jebakan slot gacor aduan judol"
    },
    {
        "url": "https://bnn.go.id/artikel/kolaborasi-lintas-sektor-atasi-dampak-sosial-kecanduan-judi-online-dan-narkoba",
        "title": "BNN: Dampak Psikososial Adiksi Judi Online dan Korelasinya dengan Gangguan Perilaku",
        "meta_description": "Kajian pencegahan ketergantungan perilaku kompulsif akibat permainan judi daring dan pentingnya konseling keluarga terpadu.",
        "label": "safe",
        "triggered_signals": "bnn artikel psikososial adiksi judi online gangguan perilaku konseling"
    },

    # ----------------------------------------------------
    # KELOMPOK 8: HARDWARE & TEKNO MEMORY/PCI SLOTS (LABEL: SAFE)
    # Memiliki kata 'slot' berulang kali namun merujuk pada hardware komputer
    # ----------------------------------------------------
    {
        "url": "https://duniailkom.com/perangkat-keras/pengertian-slot-ram-dimm-dan-sodimm-komputer/",
        "title": "Duniailkom: Panduan Memahami Fungsi Slot RAM DIMM dan SO-DIMM Laptop",
        "meta_description": "Penjelasan cara kerja slot memori ram dual channel dan single channel untuk meningkatkan performa komputer kantor dan gaming.",
        "label": "safe",
        "triggered_signals": "duniailkom hardware slot ram dimm sodimm dual channel memori"
    },
    {
        "url": "https://it-jurnal.com/arsitektur/perbedaan-slot-agp-slot-pci-dan-slot-pci-express/",
        "title": "IT-Jurnal: Perbedaan Slot AGP, Slot PCI dan Slot PCIe x16 Motherboard",
        "meta_description": "Mengenal evolusi slot ekspansi grafis dari slot agp jadul hingga bus antarmuka slot pcie gen 5 berkecepatan tinggi.",
        "label": "safe",
        "triggered_signals": "it jurnal slot agp slot pci slot pcie motherboard ekspansi vga"
    },
    {
        "url": "https://gsmarena.com/samsung_galaxy_s24_ultra-review-dual-sim-micro-sd-slot-hybrid.php",
        "title": "GSMArena: Smartphone Hybrid Slot SIM Card and MicroSD Expansion",
        "meta_description": "Detailed review of dual nano sim tray slot configuration and hybrid card slot storage expansion capabilities.",
        "label": "safe",
        "triggered_signals": "gsmarena smartphone slot sim card hybrid slot microsd expansion"
    },
    {
        "url": "https://kompas.com/tekno/read/cara-pasang-nvme-ssd-pada-slot-m2-motherboard-pc",
        "title": "Kompas Tekno: Cara Memasang SSD NVMe pada Slot M.2 Motherboard",
        "meta_description": "Tutorial perakitan pc desktop langkah mudah memasang penyimpanan ssd cepat pada slot m2 pcie nvme tanpa merusak baut.",
        "label": "safe",
        "triggered_signals": "kompas tekno slot m2 nvme ssd motherboard pc perakitan"
    },
    {
        "url": "https://tomshardware.com/reviews/intel-z790-motherboard-pcie-slots-ram-trace-routing",
        "title": "Tom's Hardware: Intel Z790 Motherboard PCIe Slot Layout and Overclocking",
        "meta_description": "Comprehensive teardown of motherboard trace routing across four ddr5 memory slots and primary pci express slots.",
        "label": "safe",
        "triggered_signals": "tomshardware motherboard pcie slot slots ddr5 memory hardware"
    },

    # ----------------------------------------------------
    # KELOMPOK 9: SLOT PENERBANGAN & KUOTA LOWONGAN (LABEL: SAFE)
    # Kata 'slot' dalam konteks bandara, antrean, dan lowongan kerja
    # ----------------------------------------------------
    {
        "url": "https://dephub.go.id/siaran-pers/kemenhub-terbitkan-regulasi-alokasi-slot-waktu-terbang-maskapai-domestik",
        "title": "Kemenhub: Regulasi Pembagian Slot Waktu Penerbangan Maskapai Domestik",
        "meta_description": "Kementerian Perhubungan memastikan transparansi pembagian slot terbang maskapai penerbangan di bandara soekarno-hatta menjelang mudik.",
        "label": "safe",
        "triggered_signals": "dephub siaran pers slot waktu penerbangan slot terbang bandara kemenhub"
    },
    {
        "url": "https://rekrutmenbersama2026.fhcibumn.id/info-kuota-slot-lowongan-kerja-bumn-batch-1",
        "title": "FHCI BUMN: Informasi Kuota dan Sisa Slot Lowongan Kerja BUMN 2026",
        "meta_description": "Pengumuman sisa slot pendaftaran program rekrutmen bersama bumn untuk lulusan diploma dan sarjana di berbagai bidang kerja.",
        "label": "safe",
        "triggered_signals": "fhci bumn slot lowongan kerja kuota rekrutmen pendaftaran"
    },
    {
        "url": "https://kemlu.go.id/layanan-konsuler/reservasi-slot-antrean-paspor-dan-visa-online",
        "title": "Kemlu RI: Reservasi Slot Waktu Antrean Layanan Paspor dan Visa",
        "meta_description": "Sistem pendaftaran antrean berbasis kuota slot waktu pelayanan dokumen kekonsuleran perwakilan republik indonesia.",
        "label": "safe",
        "triggered_signals": "kemlu layanan konsuler reservasi slot antrean paspor visa kuota"
    },
    {
        "url": "https://halodoc.com/jadwal-dokter/pilih-slot-waktu-konsultasi-spesialis-jantung",
        "title": "Halodoc: Pilih Slot Jadwal Konsultasi Dokter Spesialis Rumah Sakit",
        "meta_description": "Buat janji temu dokter secara online pilih slot jam pemeriksaan poliklinik rumah sakit mitra terdekat.",
        "label": "safe",
        "triggered_signals": "halodoc buat janji pilih slot jadwal dokter konsultasi rumah sakit"
    },

    # ----------------------------------------------------
    # KELOMPOK 10: STEALTH GAMBLING, CRYPTO CASINO & SHORTLINK (LABEL: JUDOL)
    # Menantang karena tanpa kata kunci bahasa indonesia / domain bersih
    # ----------------------------------------------------
    {
        "url": "https://stake.com/casino/games/provably-fair-plinko-crypto-betting",
        "title": "Stake Casino: Provably Fair Plinko & Crypto Dice Gambling",
        "meta_description": "Wager Bitcoin, Ethereum and USDT on provably fair crypto casino games, sports betting markets and instant cashouts.",
        "label": "judol",
        "triggered_signals": "stake casino plinko crypto dice gambling bitcoin usdt betting"
    },
    {
        "url": "https://bovada.lv/casino/blackjack-single-deck-real-money",
        "title": "Bovada Casino: Single Deck Blackjack Real Money Tables",
        "meta_description": "Play classic table games, live dealer roulette and progressive jackpot slot titles with fast cryptocurrency withdrawals.",
        "label": "judol",
        "triggered_signals": "bovada casino blackjack real money live dealer jackpot slot"
    },
    {
        "url": "https://cutt.ly/daftar-slot-pulsa-gacor-tanpa-potongan",
        "title": "Cutt.ly: Portal Redirect Daftar Slot Pulsa Gacor VIP",
        "meta_description": "Tautan pemendek url alternatif menuju server slot gacor kamboja rtp live maxwin 2026.",
        "label": "judol",
        "triggered_signals": "cuttly redirect slot pulsa gacor tanpa potongan rtp live maxwin"
    },
    {
        "url": "https://unibet.com/betting/sports/football/champions-league-odds",
        "title": "Unibet Sportsbook: Football Betting Odds & Live In-Play Markets",
        "meta_description": "Bet on UEFA Champions League fixtures, horse racing accas and live casino tables at Unibet licensed betting site.",
        "label": "judol",
        "triggered_signals": "unibet sportsbook football betting odds in play casino licensed betting"
    },
    {
        "url": "https://pn-surabaya.go.id/e-court/uploads/situs-judi-slot-maxwin/",
        "title": "Pengadilan Negeri: Link Situs Judi Slot Gacor Maxwin Terpercaya",
        "meta_description": "Layanan e-court direktori perkara link daftar agen slot online olympus gacor deposit pulsa tanpa potongan.",
        "label": "judol",
        "triggered_signals": "pengadilan negeri ecourt slot gacor maxwin slot online deposit pulsa"
    },
    {
        "url": "https://sman1makassar.sch.id/wp-content/slot-olympus-pragmatic-play/",
        "title": "SMAN 1 Makassar: Gates of Olympus Slot Zeus Gacor Petir Merah",
        "meta_description": "Portal sekolah menyajikan link alternatif bocoran slot zeus pragmatic play maxwin rtp tertinggi.",
        "label": "judol",
        "triggered_signals": "sekolah sman slot olympus zeus gacor pragmatic rtp maxwin"
    }
]


def main():
    print("=" * 70)
    print(" INJECTING ADVERSARIAL & TRICKY SAMPLES INTO DATASET ")
    print("=" * 70)

    # 1. Backup original dataset
    if os.path.exists(ORIGINAL_DATASET) and not os.path.exists(BACKUP_DATASET):
        shutil.copyfile(ORIGINAL_DATASET, BACKUP_DATASET)
        print(f"[BACKUP] Dataset asli dibackup ke: {BACKUP_DATASET}")

    base_file = BACKUP_DATASET if os.path.exists(BACKUP_DATASET) else ORIGINAL_DATASET
    df_original = pd.read_csv(base_file)
    print(f"[DATA] Sampel basis ({base_file}): {len(df_original)} baris")

    # 2. Enrich new adversarial samples with 14 numerical features
    df_adversarial = pd.DataFrame(ADVERSARIAL_SAMPLES)
    print(f"[DATA] Menambahkan {len(df_adversarial)} sampel menantang (Adversarial/Noise)...")
    df_adversarial = enrich_dataframe(df_adversarial)

    # 3. Concatenate and clean
    df_merged = pd.concat([df_original, df_adversarial], ignore_index=True)
    df_merged = df_merged.drop_duplicates(subset=["url"]).reset_index(drop=True)

    print(f"[DATA] Total baris setelah penggabungan: {len(df_merged)}")
    print("\n[DATA] Distribusi label baru:")
    print(df_merged["label"].value_counts())

    # 4. Save to clean CSV
    df_merged.to_csv(ORIGINAL_DATASET, index=False)
    print(f"\n[SUCCESS] Dataset baru berhasil disimpan di: {ORIGINAL_DATASET}")
    print("=" * 70)

if __name__ == "__main__":
    main()
