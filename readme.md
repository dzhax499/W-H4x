# 1. Install dependensi (Kali/Parrot)
sudo apt update
sudo apt install -y aircrack-ng reaver hcxtools hcxdumptool wordlists

# 2. Simpan script
nano wifi_tester.sh          # paste isi di atas
chmod +x wifi_tester.sh

# 3. Jalankan
sudo ./wifi_tester.sh