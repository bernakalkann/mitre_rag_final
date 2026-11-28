# Canlı Kanıt

Canlı Kanıt, kullanıcı tarafından seçilen tek bir ayar dosyasındaki içerik değişikliğini
yerel Analiz Masası’na gönderir. Kullanıcı uyarıyı **Asistana gönder** ile açtığında
MITRE ATT&CK ve NIST CSF 2.0 adayları mevcut analiz akışında aranır. Ardından
“Bu uyarı neden geldi, neyi kontrol etmeliyim?” sorusu sohbet kutusuna doldurulur.
Soru gönderildiğinde yerel Ollama modeli mevcut iki kaynaklı takip sorusu akışını kullanır.
Ekrandaki uyarı zamanı panelin kaydı aldığı zamandır.

## Mac uygulamasını hazırlama

macOS 13 veya daha yeni bir sürüm ve Xcode Command Line Tools gerekir. Proje klasöründe
`sh scripts/build_mac_companion.sh` çalıştırılır. Betik, çalıştığı Mac’in mimarisi için
uygulamayı derler ve yerel web panelinin sunacağı ZIP dosyasını üretir. Uygulama demo
dağıtımı için yerel olarak imzalanır. Apple noter onayı olmadığı için macOS açılışta
onay isteyebilir.

Panel `python -m uvicorn web.server:app --host 127.0.0.1 --port 8503` komutuyla
açılır. Oturum açtıktan sonra **Canlı Kanıt → Mac için indir** seçilir. ZIP’teki
uygulama açılır ve izlenecek bir dosya seçilir. Panelden alınan beş dakikalık tek
kullanımlık kod Mac uygulamasına yapıştırılır, ardından **Bağlan ve izle** seçilir.
Panel ve masaüstü uygulaması aynı Mac’te çalışır.

## Gözlem ve sınırları

SwiftUI, dosya seçimi ve eşleştirme için yerel bir macOS arayüzü sağlar. CryptoKit ile
seçilen dosyanın SHA-256 özeti yaklaşık bir saniyede bir hesaplanır. İlk okuma
başlangıç değeridir. Değişen özet için yalnızca dosya adı ve olay kimliği loopback
üzerinden gönderilir. Dosya içeriği, özeti ve tam yolu Mac uygulamasında kalır.
Ayar dosyasının değiştiği gözlemlenebilir. Değişikliği yapan kullanıcı veya süreç
hakkında çıkarım yapmak için başka kanıt gerekir.

Bir hesap bir Mac uygulamasını eşleştirebilir. Son 30 uyarı sunucunun belleğinde
tutulur. **Bağlantıyı kaldır** bu uyarıları temizler ve cihaz belirtecini iptal eder.
Sunucu yeniden başlatıldığında eşleştirme tekrarlanır. Asistana gönderilen uyarı
mevcut sohbet kaydının parçası olarak saklanabilir. Tarama aralığı içinde değişip
eski içeriğine dönen kısa değişiklikler kaçırılabilir.
