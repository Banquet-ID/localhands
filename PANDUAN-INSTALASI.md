# Panduan Instalasi LocalHands

Aturan main: satu langkah, berhenti, kabari Muse hasilnya. Jangan kirim API key, token Settings, password, atau screenshot yang menampilkan API key lewat chat.

## Langkah 1 — Jalankan agent

Prasyarat: laptop Windows 64-bit dan file `LocalHands-0.2.17.exe` dari Muse.

1. Simpan exe di folder yang mudah ditemukan, misalnya `C:\LocalHands\LocalHands-0.2.17.exe`.
2. Klik dua kali exe tersebut.
3. Windows SmartScreen mungkin memperingatkan karena exe belum ditandatangani sertifikat code-signing. Jangan lanjut bila nama file/hash tidak sama dengan yang Muse kirim.
4. Jendela agent menampilkan alamat Settings lokal.
5. Buka alamat Settings itu di browser laptop.
6. Tambahkan folder yang Anda izinkan, lalu berhenti dan kabari Muse: “udah langkah 1”.

Jangan tutup jendela agent selama pilot. Menutup jendela menghentikan agent.

Sejak v0.2.15 Settings membuka satu dashboard utama hitam/lime seperti program. Klik kartu menu (Files, Program, Browser, Bersih-bersih, Log, Pengaturan) untuk pindah ke page-nya, lalu pakai tombol kembali ke Dashboard. Font Manjari Bold dan Inter sudah ter-embed di aplikasi, tidak perlu memasang font apa pun.

## Langkah 2 — Hubungkan Chrome harian

1. Di Chrome harian buka `chrome://inspect/#remote-debugging`.
2. Aktifkan remote debugging.
3. Kembali ke Settings agent.
4. Tekan **Hubungkan Chrome harian**.
5. Klik **Allow** pada dialog Chrome.
6. Status Settings harus menunjukkan Chrome harian terhubung.
7. Berhenti dan kabari Muse: “udah langkah 2”.

## Langkah 3 — Tailscale Serve privat

Prasyarat: Tailscale di laptop sudah login ke tailnet Anda, MagicDNS aktif, dan HTTPS Certificates aktif. Ini **Serve**, bukan Funnel.

Sejak v0.2.7 agent menyelaraskan Serve ke port aktualnya sendiri setiap start, jadi langkah manual ini biasanya tidak perlu lagi — port agent boleh pindah (8765 kepakai aplikasi lain) tanpa bikin koneksi putus. Cukup verifikasi di PowerShell laptop:

```powershell
tailscale serve status
```

Target Serve harus menunjuk port yang tampil di Settings agent. Bila tidak (misalnya Tailscale baru login setelah agent start), restart agent, atau pakai fallback manual:

```powershell
tailscale serve --bg <PORT_YANG_TAMPIL_DI_SETTINGS>
tailscale serve status
```

Hasil auto-sync tercatat di audit log Settings (`tailscale_sync`). Fitur ini bisa dimatikan dengan environment variable `LOCALHANDS_TAILSCALE_SYNC=off`.

Catat nama MagicDNS laptop yang tampil, bentuknya seperti `nama-laptop.tailnet.ts.net`. Nama host ini boleh dikirim ke Muse; API key tidak boleh.

Berhenti dan kabari Muse nama MagicDNS-nya.

Untuk mematikan Serve nanti:

```powershell
tailscale serve --https=443 off
```

## Langkah 4 — Muse masuk tailnet

Muse akan memulai join Tailscale dari sisi Muse dan mengirim link persetujuan. pemilik menyetujui device Muse di link tersebut. Jangan kirim password Tailscale lewat chat.

## Langkah 5 — API key ke koneksi aman Muse

1. Di Settings agent tekan **Tampilkan API key**.
2. Muse mengirim halaman koneksi aman Muse untuk host MagicDNS laptop.
3. Masukkan API key hanya di halaman aman itu.
4. Jangan tempel API key di WhatsApp/chat.

## Langkah 6 — Tes core loop

Muse akan menguji berurutan:

1. Health agent.
2. List folder pilihan pemilik.
3. Baca satu file teks.
4. Ambil satu file atas perintah pemilik.
5. Buka satu file di laptop.
6. Daftar tab Chrome harian.
7. Buka URL dan screenshot tab.
8. Buktikan file di luar folder izin dan `.ssh` ditolak.

## Pindah ke versi baru

1. Di Settings agent lama, tekan tombol merah **Matikan LocalHands** (pilih matikan sekarang saja supaya autostart tetap).
2. Jalankan exe versi baru sekali (double-click). Settings terbuka; config, API key, folder izin, dan tick program lama tetap dipakai apa adanya.
3. Kabari Muse; Muse memverifikasi health menunjukkan versi baru. Auto-sync Tailscale Serve berjalan sendiri saat start.

Jangan menjalankan exe baru selagi agent lama masih hidup — single-instance akan membuka Settings agent lama, bukan menggantinya.

## Mematikan LocalHands

Ada tiga hal yang beda, jangan ketuker:

- **Tutup tab Settings** — LocalHands tetap jalan di latar. Muse masih bisa akses laptop.
- **Pause agent** di Settings — LocalHands hidup, tapi menolak perintah Muse sampai Anda tekan Resume.
- **Tombol merah Matikan LocalHands** di atas halaman Settings — proses mati beneran, hilang dari Task Manager. Muse tidak bisa akses laptop sampai Anda jalankan exe-nya lagi manual. Di konfirmasi ada pilihan: matikan sekarang saja (autostart tetap, hidup lagi saat login Windows berikutnya) atau matikan + autostart off (tidak hidup lagi sendiri).

## Berhenti darurat

- Tekan tombol merah **Matikan LocalHands** di Settings, atau
- tekan **Pause agent** di Settings, atau
- jalankan `tailscale serve --https=443 off`, atau
- putuskan kontrol Chrome dari Settings dan matikan remote debugging di `chrome://inspect/#remote-debugging`.

## MCP MT5 (opsional, v0.2.14)

Supaya Muse bisa memakai MCP server bawaan MT5 di laptop ini:

1. Di MT5 buka **Tools > Options > MCP**, aktifkan MCP server, dan buat/salin bearer token-nya. Jangan kirim token itu lewat chat.
2. Di laptop yang sama, buat folder `%LOCALAPPDATA%\LocalHands` bila belum ada (tekan Win+R, ketik `%LOCALAPPDATA%`, Enter).
3. Di folder itu buat file teks bernama persis `mt5-mcp-token.txt`, isi hanya token dari langkah 1, simpan. Kalau chip di langkah 4 tetap **TOKEN BELUM** padahal file-nya ada (AppData bisa tervirtualisasi untuk proses LocalHands), taruh file yang sama di folder **Downloads** atau di folder yang sama dengan exe LocalHands yang sedang jalan — sejak v0.2.14 dua lokasi itu ikut dicari.
4. Buka Settings LocalHands: chip **MCP MT5** harus menunjukkan **TOKEN TERPASANG**. Chip itu tidak pernah menampilkan isi token. Kalau masih **TOKEN BELUM**, chip menampilkan path yang dicari LocalHands — cocokkan dengan lokasi file di langkah 3. File boleh disimpan Notepad sebagai UTF-8 maupun Unicode (UTF-16), dua-duanya terbaca.
5. Kabari Muse “token MCP MT5 udah”. MT5 harus tetap jalan supaya MCP server-nya bisa dihubungi; kalau MT5 mati, Muse menerima error 502 yang jelas.
