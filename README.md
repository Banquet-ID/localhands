# LocalHands — Your Muse Partner

**Stop clicking. Start delegating.**

LocalHands adalah aplikasi Windows kecil yang memberi Muse "tangan" di laptop Anda sendiri. Muse berpikir dan memberi perintah; LocalHands yang mengerjakan di mesin Anda: membuka file, menjalankan program yang Anda izinkan, dan mengendalikan Chrome harian Anda — secara lokal, privat, dan hanya dengan izin Anda.

## Tujuan

AI assistant yang berjalan di cloud tidak bisa menyentuh file, program, dan browser yang sudah login di laptop Anda. LocalHands menjembatani itu tanpa menyerahkan kendali: pemilik laptop menentukan folder mana yang boleh diakses dan program mana yang boleh dijalankan. Di luar izin itu, agent menolak.

## Fitur

- **Your files, fetched.** List, baca, download, upload, dan buka file di folder yang Anda izinkan di Settings.
- **Your apps, launched.** Agent memindai program terpasang dari banyak sumber (registry, Start Menu, Desktop, taskbar, App Paths, Program Files, AppData, WindowsApps, PATH, proses berjalan); Anda men-tick yang boleh dijalankan. Yang tidak di-tick tidak bisa dijalankan.
- **Your Chrome, driven.** Buka tab, navigasi, klik, ketik, snapshot teks halaman, dan screenshot di Chrome harian Anda lewat remote debugging resmi Chrome.
- **Upload file ke form web (v0.2.16).** `POST /api/browser/upload-file` memasang file lokal ke `input[type=file]` halaman lewat sesi CDP yang sudah terhubung (`DOM.setFileInputFiles`), jadi import file ke form web (mis. Import employee shift Talenta) jalan tanpa jendela picker Windows dan tanpa dialog Allow Chrome baru — automation tidak perlu Anda di depan laptop selama Chrome + LocalHands hidup dan terhubung. Guard file yang sama berlaku: path sensitif diblokir walau Full Akses nyala, tanpa Full Akses file wajib di folder izin Settings. Selector default `input[type="file"]`, agent memverifikasi input berisi tepat satu file dan mencatat audit `browser_upload_file`. Tidak ada JavaScript bebas yang diekspos.
- **Computer-use desktop (v0.2.17).** Tangan GUI cadangan terakhir sesudah jalur terstruktur (file, program ter-tick, browser CDP): `GET /api/desktop/screenshot` (PNG layar utama + header ukuran layar), `GET /api/desktop/windows` (judul, proses, posisi/ukuran, aktif), `POST /api/desktop/click` `{x,y,button}`, `POST /api/desktop/type` `{text}` (Unicode), `POST /api/desktop/key` `{key}` (whitelist enter/tab/esc/space/backspace/delete/panah/home/end/pageup/pagedown/f1-f12, boleh `ctrl+`/`alt+`/`shift+`), dan `POST /api/desktop/scroll` `{x,y,deltaY}`. Semua wajib **Full Access aktif** dan tercatat di audit log; isi teks yang diketik dan judul window tidak pernah masuk audit (hanya panjang teks dan jumlah window). Koordinat piksel fisik layar utama saja — agent menyetel DPI awareness per-monitor sebelum mengukur, screenshot, dan klik, jadi koordinat screenshot = koordinat klik; monitor kedua tidak ditangkap/diklik di versi ini. Layar terkunci/tidur gagal jujur, tidak ada bypass. Klik visual tidak deterministik: pakai screenshot bukti sebelum dan sesudah aksi penting.
- **Auto-sync Tailscale Serve (v0.2.7).** Port agent bisa pindah bila 8765 dipakai aplikasi lain (fallback 18765/28765/port bebas), sedangkan target `tailscale serve` bersifat statis — itu penyebab koneksi 502/404 berulang yang dulu harus dibenerin manual. Sekarang, sesaat setelah agent start, agent menyelaraskan Serve ke port aktualnya sendiri (`tailscale serve --bg <port>`, argumen tetap + port numerik listener, tanpa shell, timeout 15 detik, di background). `tailscale.exe` dicari di PATH lalu folder instalasi umum. Kegagalan (Tailscale belum terpasang/login) hanya tercatat di audit log dan agent tetap jalan; perintah manual tetap jadi fallback. Matikan fitur ini dengan environment variable `LOCALHANDS_TAILSCALE_SYNC=off`.
- **Full Akses.** Pemilik bisa menyalakan akses bebas folder+program 30 menit, 1 jam, atau permanen — hanya dari Settings lokal, tercatat di audit log. Permanen butuh konfirmasi dua langkah dan tetap nyala melewati restart sampai dimatikan manual.
- **Tombol OFF (v0.2.6).** Tombol merah **Matikan LocalHands** di atas halaman Settings mematikan proses beneran (hilang dari Task Manager), dengan pilihan matikan sekarang saja (autostart tetap, hidup lagi saat login Windows berikutnya) atau matikan + autostart off. Beda tiga hal: tutup tab Settings = agent tetap jalan; Pause = agent hidup tapi menolak perintah Muse; OFF = proses mati, Muse tidak bisa akses laptop sampai exe dijalankan lagi manual. Endpoint shutdown hanya bisa dipanggil dari Settings lokal (loopback + token Settings); API key jarak jauh/Tailscale ditolak, jadi Muse tidak bisa mematikan agent dari jauh. Program yang sedang dijalankan agent ikut dihentikan; config/API key/folder izin/tick/Full Akses tidak berubah.
- **Bersih-bersih aman (v0.2.5, kategori digeneralisasi v0.2.10).** Preview dulu, lalu item sampah dari tiga kategori predefined saja (Temp pengguna >24 jam; folder `_tmp`/`tmp` di root tiap folder izin Settings >7 hari, label preview menyebut folder yang benar-benar ada; exe LocalHands/KakamLaptopAgent versi lama di Downloads, folder exe yang berjalan, root folder izin, dan subfolder `Tools`-nya, selain yang berjalan dan versi tertinggi) dipindah ke karantina `%LOCALAPPDATA%\LocalHands\Quarantine\<timestamp>` dengan manifest JSON — bukan hapus permanen, bisa di-restore, restore menolak menimpa. Kategori mengikuti folder izin mesin itu, jadi tidak ada lagi kategori khusus drive `A:` laptop kantor; id kategori lama `tmp-a` dipertahankan demi kompatibilitas API. Downloads hanya dipindai untuk pola exe LocalHands lama; Documents/Recycle Bin/Windows Temp/cache Chrome/registry tidak pernah disentuh fitur ini; symlink dan file terkunci dilewati dan dilaporkan.
- **Uninstall program (v0.2.8, diperbaiki v0.2.9).** Muse bisa melihat aplikasi terpasang dari registry Uninstall (HKLM/WOW6432Node/HKCU; komponen sistem dan entri tanpa uninstaller tidak ditampilkan) dan mencopotnya tanpa shell, dengan `confirm` eksplisit wajib. Server yang menentukan command dari scan segar — client hanya menyebut id aplikasi atau wingetId, raw uninstall string tidak pernah keluar lewat API. Urutan eksekusi: QuietUninstallString bila ada, lalu pola silent yang dikenal (MSI `/qn`, WiX Burn `/uninstall /quiet`, NSIS `/S`, Inno Setup `/VERYSILENT`), selain itu uninstaller GUI apa adanya — mode GUI bisa minta klik Anda di layar laptop. Aplikasi Store (Get Help, Outlook baru, Media Player, Intel Unison, Spotify, dll) dicopot lewat winget silent; `GET /api/programs/winget-list` (v0.2.9) menampilkan daftar winget (nama, id, versi, source) supaya id Store yang persis diketahui sebelum uninstall. UninstallString berbentuk nama exe telanjang seperti `MsiExec.exe /X{GUID}` (mis. Amazon Corretto) di-resolve lewat PATH sejak v0.2.9 — di v0.2.8 bentuk ini gagal 422. LocalHands sendiri dan Tailscale diblokir, shell host ditolak, satu uninstall dalam satu waktu, prosesnya tercatat seperti program-run (status + exit code) dan masuk audit log. Komponen Windows/Office yang tidak terdaftar sebagai aplikasi tidak bisa dicopot lewat jalur ini.
- **Jembatan MCP MT5 (v0.2.14).** MT5 (build 6415) punya MCP server bawaan yang hanya mendengar di `127.0.0.1:22346` laptop yang sama. Endpoint terautentikasi `POST /api/mt5-mcp` meneruskan body JSON-RPC apa adanya ke server lokal itu (tujuan tetap, bukan URL dari request; redirect tidak diikuti; timeout 60 detik; rate limit 60/menit) dan meneruskan response JSON/SSE apa adanya. Bearer token MT5 dibaca dari file lokal `%LOCALAPPDATA%\LocalHands\mt5-mcp-token.txt` — token tidak pernah keluar lewat API, tidak masuk audit (audit hanya method JSON-RPC + nama tool), dan tidak masuk pesan error. Token belum dipasang = 503, MT5 tidak jalan = 502. Sejak v0.2.12 pencarian token mencoba berurutan `os.UserCacheDir()`, `%LOCALAPPDATA%`, lalu `%USERPROFILE%\AppData\Local` (env proses bisa beda dari Explorer); v0.2.14 menambah `%USERPROFILE%\Downloads\mt5-mcp-token.txt` dan `mt5-mcp-token.txt` di folder exe LocalHands yang sedang jalan, karena di MSI file di AppData tidak ketemu dari proses ini padahal ada di Explorer (dugaan virtualisasi AppData). Health dan chip Settings melaporkan token terpasang/belum (`mt5McpTokenInstalled`) plus path kandidat yang dipakai/dicari (`mt5McpTokenPath`, path saja) dan diagnosis per kandidat (`mt5McpTokenDiag`: exists/size/readError/trimmedLength, tanpa isi file; v0.2.13). File token UTF-16LE/BE atau UTF-8 ber-BOM (simpanan Notepad) di-decode otomatis.
- **Dashboard Settings multi-page (v0.2.15).** Satu dashboard utama bersih seperti program di canvas hitam: tile logo lh lime, headline besar, statistik status angka lime, kartu menu staggered charcoal/lime, banner Full Access lime bergrid, dan tombol OFF merah. Klik menu pindah ke page berikutnya (Files, Program, Browser, Bersih-bersih, Log, Pengaturan) dengan ritme putih/lime, ada tombol kembali ke Dashboard. Font Manjari Bold (headline/angka) dan Inter (isi/UI) ter-embed sebagai subset woff2 base64 berlisensi SIL OFL 1.1 di `settings.html`, jadi tampilan tetap sama di laptop tanpa font itu terpasang. Diperiksa dengan antislop/unslop: 0 temuan kritis.
- **Audit log lokal** untuk setiap aksi, tanpa isi file/API key.
- **Background tanpa konsol.** Binary GUI Windows; double-click membuka Settings, agent jalan tersembunyi, autostart opsional.

## Screenshot

Screenshot memakai data dummy/contoh, bukan data pengguna asli.

**Settings utama** — panel Files, Programs, dan Browser, plus tombol OFF merah di kanan atas.

![Settings utama LocalHands](docs/screenshots/01-settings-utama.svg)

**Pilih program** — hasil pindaian program terpasang; pemilik men-tick yang boleh dijalankan Muse, program berisiko berlabel BERISIKO.

![Pilih program yang boleh dijalankan](docs/screenshots/02-pilih-program.svg)

**Full Akses** — kartu Permission needed: Allow 30 menit, 1 jam, atau Permanen, hanya bisa dinyalakan dari Settings lokal.

![Full Akses sementara dan permanen](docs/screenshots/03-full-akses.svg)

**Bersih-bersih aman** — preview sampah per kategori sebelum dipindah ke karantina, bukan hapus permanen.

![Preview bersih-bersih aman](docs/screenshots/04-bersih-bersih.svg)

**Tombol OFF** — konfirmasi mematikan proses beneran, dengan pilihan autostart tetap atau ikut dimatikan.

![Konfirmasi tombol OFF](docs/screenshots/05-tombol-off.svg)

**Landing page** — halaman perkenalan LocalHands: "Stop clicking. Start delegating."

![Landing page LocalHands](docs/screenshots/06-landing-page.svg)

## Cara kerja

```
Muse (cloud) --HTTPS privat Tailscale--> LocalHands (loopback di laptop)
                                            |- folder izin (dipilih pemilik)
                                            |- program ter-tick (dipilih pemilik)
                                            '- Chrome harian (remote debugging)
```

Agent hanya bind loopback. Akses jarak jauh hanya lewat Tailscale Serve HTTPS pada MagicDNS laptop Anda (bukan tunnel publik), dilindungi API key 256-bit yang di Windows tersimpan terenkripsi DPAPI. Settings hanya bisa dibuka dari laptop itu sendiri.

## Cara pakai

1. Build atau ambil `LocalHands-0.2.17.exe`, jalankan (double-click). Halaman Settings terbuka.
2. Pilih folder yang boleh diakses Muse. Kosong = akses file mati.
3. Tick program yang boleh dijalankan, lalu simpan. Kosong = tidak ada program yang bisa dijalankan.
4. Pasang Tailscale di laptop dan di sisi Muse, login, dan aktifkan MagicDNS + HTTPS Certificates. Agent menyelaraskan `tailscale serve` ke port aktualnya sendiri setiap start (v0.2.7); perintah manual `tailscale serve --bg <port>` hanya fallback bila auto-sync gagal (cek audit log di Settings).
5. Masukkan API key dari Settings ke koneksi aman Muse. Jangan pernah kirim API key lewat chat.
6. Opsional: hubungkan Chrome harian dari Settings (`chrome://inspect/#remote-debugging`).

Panduan langkah demi langkah: `PANDUAN-INSTALASI.md`.

## Batas

- Windows saja saat ini (tidak ada versi Mac/Linux untuk pemakaian; kode Go bisa di-build untuk pengujian).
- Agent tidak bisa mengklik di dalam jendela aplikasi desktop; ia menjalankan program dan mengendalikan Chrome.
- Laptop mati/sleep = agent tidak bisa diakses; perintah gagal, tidak mengantre.
- Tidak ada PowerShell bebas, telemetri, auto-update, atau elevasi admin.

## Lisensi

Belum dipilih pemilik proyek — keputusan pending. Sampai lisensi ditambahkan, kode ini tidak berlisensi terbuka.

---


## Keputusan yang terkunci

- Folder izin ditentukan pemilik sendiri di Settings. Daftar kosong berarti akses file mati.
- Browser adalah Chrome harian pemilik.
- Download file dari folder izin berjalan otomatis atas perintah pemilik, tanpa popup setiap file.
- Program yang boleh dijalankan dipilih pemilik sendiri di Settings lokal: agent memindai program terpasang dari banyak sumber (registry Uninstall, Start Menu, Desktop user/public/OneDrive, taskbar pinned, App Paths registry, scan exe terbatas Program Files/Program Files (x86)/%LOCALAPPDATA%\Programs level 1-2 dengan heuristik exe utama + batas waktu/jumlah, alias WindowsApps, PATH di luar folder sistem Windows, dan proses yang sedang berjalan), pemilik men-tick yang diizinkan lalu menyimpan. Hasil pindaian menampilkan sumbernya, bisa dicari dan difilter per sumber/status tick, uninstaller/updater/helper masuk kelompok "Lainnya/Helper" (tidak dibuang), dan interpreter/installer (Python, Node, msiexec, dll) berlabel BERISIKO dengan konfirmasi khusus sebelum tick. Yang tidak di-tick tidak bisa dijalankan. Daftar kosong berarti tidak ada program yang bisa dijalankan. Tambah manual + tombol Browse file .exe adalah cadangan bila program tetap tidak muncul.
- Full Akses: pemilik bisa menyalakan akses bebas folder+program selama 30 menit atau 1 jam (sementara, mati sendiri, tidak persisten), atau permanen (v0.2.4: konfirmasi dua langkah di Settings lokal, persisten melewati restart sampai dimatikan manual, banner peringatan tampil selama aktif). Keduanya hanya dari Settings lokal dan tidak bisa dinyalakan lewat API remote (tidak ada route API untuk itu). Selama aktif, audit berpenanda FULL / FULL-PERMANEN dan health menampilkan `fullAccess`/`fullAccessPermanent`/`fullAccessMode`. Path sensitif dan shell host tetap diblokir bahkan selama Full Akses. Default mati.
- Config lama tetap jalan setelah rebrand: folder config `%APPDATA%\KakamLaptopAgent` dipertahankan apa adanya (folder izin, program ter-tick, dan API key DPAPI tidak berubah), nama value autostart registry dan mutex single-instance juga dipertahankan supaya tidak dobel.

## Keamanan

- Agent bind loopback saja, mencoba port 8765 lalu 18765/28765/port bebas bila bentrok. Port aktif tampil di halaman Settings (Alamat lokal). Setiap start, agent menjalankan `tailscale serve --bg <port aktual>` sendiri (argumen tetap, tanpa shell, timeout, hasil tercatat di audit log) supaya target Serve tidak basi saat port pindah; opt-out lewat `LOCALHANDS_TAILSCALE_SYNC=off`. Auto-sync tidak mengubah config/API key/folder izin.
- Akses jarak jauh hanya melalui Tailscale Serve HTTPS pada MagicDNS laptop, bukan Funnel/tunnel publik.
- API key 256-bit, di Windows disimpan terenkripsi DPAPI untuk user yang sama.
- Settings hanya dari laptop lokal dan token sesi yang dicetak saat agent start. Request hasil proxy Tailscale ditolak untuk Settings.
- Path guard menolak keluar folder izin, symlink/junction keluar root, `.ssh`, `.env`, private key, profil Chrome, dan area sensitif lain.
- Tidak ada PowerShell bebas, telemetri, auto-update, atau autostart admin.
- Menjalankan program: hanya dari daftar tick pemilik, dipanggil dengan nama/id (bukan path bebas dari request), tanpa shell, tanpa elevasi/admin. Pengecualian satu-satunya: selama Full Akses aktif (sementara maks 1 jam atau permanen, dinyalakan pemilik dari Settings lokal), program .exe boleh dipanggil dengan path absolut. Shell/script host (cmd, PowerShell, pwsh, wscript, dan sejenisnya) tidak bisa didaftarkan dan tetap ditolak total, termasuk selama Full Akses. Argumen hanya flag sederhana dan path di dalam folder izin (atau path non-sensitif selama Full Akses); karakter shell ditolak. Hasil pindaian program terpasang hanya tampil di Settings lokal; API hanya melihat program yang sudah di-tick, termasuk selama Full Akses.
- Agent hanya bisa menghentikan proses yang ia jalankan sendiri. Output proses dicatat terbatas (maks 5 MB per proses) di folder config agent.
- Audit log lokal tanpa isi file/API key.
- Pause dari Settings menghentikan tool selain health; proses tetap hidup. Untuk mematikan proses beneran pakai tombol OFF **Matikan LocalHands** di Settings lokal — endpoint-nya menolak API key jarak jauh.
- Build Windows adalah binary GUI-subsystem (`-H=windowsgui`): tidak ada jendela konsol/PowerShell yang menetap. Double-click exe membuka Settings sekali untuk setup, lalu agent jalan tersembunyi di background; menutup halaman Settings tidak mematikan agent. Double-click lagi saat agent jalan membuka Settings lagi. Autostart (`--background`) tidak membuka apa pun. Program yang dijalankan agent tampil normal sebagai aplikasinya sendiri, tanpa jendela shell tambahan.
- Karena tidak ada konsol, error saat agent gagal jalan ditulis ke `agent-error.log` di folder config agent dan ditampilkan sebagai kotak pesan yang menunjuk file log itu.

## Chrome harian

Chrome modern tidak mengizinkan `--remote-debugging-port` pada profil default. Agent memakai jalur resmi `chrome://inspect/#remote-debugging`:

1. Buka `chrome://inspect/#remote-debugging` di Chrome harian.
2. Aktifkan remote debugging.
3. Di Settings agent tekan **Hubungkan Chrome harian**.
4. Klik **Allow** pada dialog Chrome.

Agent mempertahankan satu koneksi CDP persisten agar dialog Allow tidak muncul untuk setiap perintah. Putuskan dari Settings bila selesai.

## Instalasi pilot

Panduan langkah demi langkah ada di `PANDUAN-INSTALASI.md`. Jangan lompat langkah dan jangan kirim API key/token Settings lewat chat.

## Build

```powershell
go test ./...
$env:GOOS='windows'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go build -trimpath -ldflags='-s -w -H=windowsgui' -o dist/LocalHands-0.2.17.exe .
```

Icon exe LocalHands (monogram lh + titik lime) tertanam lewat `rsrc_windows_amd64.syso` (resource RT_ICON/RT_GROUP_ICON, 6 ukuran PNG dari `localhands.ico`). Regenerasi dengan `python3 tools-make-icon-syso.py` bila logo berubah; tidak perlu rsrc/goversioninfo.

```powershell
```

## API ringkas

Semua endpoint tool memerlukan `Authorization: Bearer <API key>`.

- `GET /api/health`
- `GET /api/files/list?path=...`
- `GET /api/files/read?path=...`
- `GET /api/files/download?path=...`
- `POST /api/files/upload?path=...&overwrite=false`
- `POST /api/open` dengan JSON `{"path":"..."}`
- `GET /api/programs` daftar program yang di-tick pemilik saja
- `GET /api/programs/installed` daftar aplikasi terpasang dari registry Uninstall (id, nama, versi, publisher, quiet, source; tanpa raw uninstall string)
- `GET /api/programs/winget-list` daftar aplikasi versi winget (nama, id, versi, source; raw lines bila parsing tabel gagal), timeout 120 detik
- `POST /api/programs/uninstall` dengan JSON `{"id":"...","confirm":true}` atau `{"wingetId":"Spotify.Spotify","confirm":true}` — confirm wajib, satu uninstall dalam satu waktu, balas mode `quiet|silent|gui` + proses (cek lewat `/api/programs/status`)
- `POST /api/programs/run` dengan JSON `{"program":"Unreal Editor","args":["D:\\Proyek\\Game.uproject","-log"],"workingDirectory":"D:\\Proyek"}` (`workingDirectory` opsional, harus di dalam folder izin)
- `GET /api/programs/status` atau `GET /api/programs/status?id=...`
- `POST /api/programs/stop` dengan JSON `{"id":"..."}` hanya proses yang dijalankan agent
- `GET /api/settings/programs/discovered` pindaian program terpasang (dengan sumber, kelompok utama/helper, label berisiko), hanya Settings lokal (loopback + token Settings), bukan API
- `POST /api/settings/programs/browse` pemilih file .exe native Windows, hanya Settings lokal
- `POST /api/settings/full-access` `{minutes:30|60}` dan `POST /api/settings/full-access/stop`, hanya Settings lokal; tidak ada padanannya di API remote
- `GET /api/health` juga melaporkan `name`, `slogan`, `fullAccess`, `fullAccessSecondsRemaining`
- `GET|POST /api/cleanup/preview` preview per kategori (jumlah, byte, daftar, yang dilewati); kategori opsional, path tidak pernah diterima dari request
- `POST /api/cleanup/run` dengan JSON `{"categories":["temp-user"],"confirm":true}` — kategori eksplisit + confirm wajib; memindah ke karantina + manifest
- `POST /api/cleanup/restore` dengan JSON `{"manifestPath":"..."}` — mengembalikan dari karantina, menolak menimpa file yang sudah ada
- `GET /api/browser/status`
- `POST /api/browser/connect`
- `POST /api/browser/disconnect`
- `GET /api/browser/tabs`
- `POST /api/browser/open` dengan JSON `{"url":"https://..."}`
- `POST /api/browser/navigate` dengan JSON `{"targetId":"...","url":"https://..."}`
- `POST /api/browser/click` dengan JSON `{"targetId":"...","selector":"..."}`
- `POST /api/browser/click-text` dengan JSON `{"targetId":"...","text":"TIME OFF","exact":true}`
- `GET /api/browser/snapshot?targetId=...` untuk teks halaman dan kontrol yang terlihat
- `POST /api/browser/type` dengan JSON `{"targetId":"...","selector":"...","text":"...","submit":false}`
- `GET /api/browser/screenshot?targetId=...`
- `GET /api/desktop/screenshot` PNG layar utama (header `X-Screen-Width`/`X-Screen-Height`), wajib Full Access
- `GET /api/desktop/windows` daftar window terlihat, wajib Full Access
- `POST /api/desktop/click` `{x,y,button}` klik koordinat layar utama, wajib Full Access
- `POST /api/desktop/type` `{text}` ketik teks Unicode, wajib Full Access
- `POST /api/desktop/key` `{key}` tombol whitelist (boleh `ctrl+`/`alt+`/`shift+`), wajib Full Access
- `POST /api/desktop/scroll` `{x,y,deltaY}` scroll roda mouse di koordinat, wajib Full Access
- `POST /api/mt5-mcp` body JSON-RPC diteruskan ke MCP server MT5 lokal `127.0.0.1:22346` (token dari `%LOCALAPPDATA%\LocalHands\mt5-mcp-token.txt`)
