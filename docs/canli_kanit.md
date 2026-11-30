# Canlı Kanıt

Canlı Kanıt, kullanıcı tarafından seçilen dosyalardaki içerik değişikliklerini
yerel Analiz Masası’na gönderir. **Asistana gönder** işlemi gözlemin kapsamını ve
ATT&CK eşleştirmesi için hangi kanıtların eksik olduğunu gösterir. Uyarının kendi
kaydı dosya adı ve panelin kayıt zamanı ile sınırlıdır. Kullanıcı **Ek kanıtla yeniden
analiz et** düğmesiyle ayar karşılaştırmasını veya ilgili süreç kaydını ekleyerek
MITRE ATT&CK ve NIST CSF 2.0 araması yapabilir.

Panelde **Uyarılar → Dosya ekle** üzerinden Mac uygulamasındaki Finder seçicisi
açılır. Dosyalar Mac uygulamasındaki **Finder’dan dosya ekle** düğmesinden de
seçilebilir. Aynı anda en fazla 20 dosya izlenebilir. İkon görünümünde dosyaya
tıklayarak o dosyanın uyarıları açılır. Dosya ikonunda ve paneldeki bildirim
zilinde kırmızı sayaç okunmamış **İncele** uyarılarını, mavi sayaç diğer
okunmamış dosya uyarılarını gösterir. Bir uyarı incelemeye açıldığında o
tarayıcıda okundu olarak işaretlenir.

Seçilen dosya bir JSON dosyasıysa ve izlenen iki izinli alanı içeriyorsa panel
`tema` ve `audit_enabled` farklarını da gösterir. Denetim açıkken **Normal**,
kapalıyken **İncele** görünür. Bu kural yalnızca dosyadaki ayarı değerlendirir.

**İncelemeyi aç** uyarıyı sohbet geçmişine kaydeder. Dosya uyarısı ve kural kararı olay kaydı olarak gösterilir. Bu incelemede
gönderilen her sohbet sorusu, olay kaydı ve ilgili kaynaklarla birlikte Ollama’ya
gider. Model yanıt veremezse panel hatayı bildirir. **Ek kanıtla yeniden analiz et**
düğmesiyle mevcut kayda başka bir kanıt eklenebilir.

## Mac uygulamasını hazırlama

macOS 13 veya daha yeni bir sürüm ve Xcode Command Line Tools gerekir. Proje klasöründe
`sh scripts/build_mac_companion.sh` çalıştırılır. Betik, çalıştığı Mac’in mimarisi için
uygulamayı derler ve yerel web panelinin sunacağı ZIP dosyasını üretir. Uygulama demo
dağıtımı için yerel olarak imzalanır. Apple noter onayı olmadığı için macOS açılışta
onay isteyebilir.

Panel `python -m uvicorn web.server:app --host 127.0.0.1 --port 8503` komutuyla
açılır. Oturum açtıktan sonra **Mac bağlantısı → Mac için indir** seçilir. ZIP’teki
uygulama açılır ve Finder üzerinden izlenecek dosyalar seçilir. Panelden alınan beş dakikalık tek
kullanımlık kod Mac uygulamasına yapıştırılır, ardından **Bağlan ve izle** seçilir.
Panel ve masaüstü uygulaması aynı Mac’te çalışır.

## Gözlem ve sınırları

SwiftUI, dosya seçimi ve eşleştirme için yerel bir macOS arayüzü sağlar. CryptoKit ile
seçilen dosyanın SHA-256 özeti yaklaşık bir saniyede bir hesaplanır. İlk okuma
başlangıç değeridir. Değişen özet için dosya adı ve olay kimliği loopback üzerinden
gönderilir. İzinli alanları içeren JSON dosyaları için bu iki alanın önceki ve güncel
değerleri de gönderilir. Dosyanın tam içeriği, özeti ve yolu Mac uygulamasında kalır.
Ayar dosyasının değiştiği gözlemlenebilir. Değişikliği yapan kullanıcı veya süreç
hakkında çıkarım yapmak için başka kanıt gerekir.

Bir hesap bir Mac uygulamasını eşleştirebilir. Son 200 uyarı sunucunun belleğinde
tutulur. **Bağlantıyı kaldır** bu uyarıları temizler ve cihaz belirtecini iptal eder.
Sunucu yeniden başlatıldığında eşleştirme tekrarlanır. Asistana gönderilen uyarı
mevcut sohbet kaydının parçası olarak saklanabilir. Tarama aralığı içinde değişip
eski içeriğine dönen kısa değişiklikler kaçırılabilir.
