# Canlı Kanıt

Canlı Kanıt, kullanıcı tarafından seçilen dosyalardaki içerik değişikliklerini
yerel Analiz Masası’na gönderir. **Asistana gönder** işlemi gözlemin kapsamını ve
ATT&CK eşleştirmesi için hangi kanıtların eksik olduğunu gösterir. Uyarının kendi
kaydı dosya adı ve panelin kayıt zamanı ile sınırlıdır. Kullanıcı **Ek kanıtla yeniden
analiz et** düğmesiyle ayar karşılaştırmasını veya ilgili süreç kaydını ekleyerek
MITRE ATT&CK ve NIST CSF 2.0 araması yapabilir.

Panelde **Dosyalar → Finder’dan dosya ekle** üzerinden Mac uygulamasındaki Finder
seçicisi açılır. Safari uygulamayı açmak için onay isterse kabul et. Dosyalar
Mac uygulamasındaki **Finder’dan dosya ekle** düğmesinden de
seçilebilir. Aynı anda en fazla 20 dosya izlenebilir. İkon görünümünde dosyaya
tıklayarak o dosyanın uyarıları açılır. Dosya ikonunda ve paneldeki bildirim
zilinde kırmızı sayaç **İncele**, mor sayaç **Uygulama**, mavi sayaç **Normal** uyarıları
gösterir. Sayaçlar yalnızca henüz görülmemiş (okunmamış) uyarıları sayar; bildirim ziline,
ilgili sekmeye (**Günlükler**, **Sistem & Ağ**, **Dosyalar**, **Uygulamalar**) veya
**İncelemeyi aç** düğmesine tıklandığında mevcut uyarılar sayaçtan düşer ancak geçmiş listesinde
renk rozeti ve *İncelendi* etiketiyle görüntülenmeye devam eder.

Mac bağlıyken yeni seçilen dosyalar ve değişiklik uyarıları açık panelde otomatik
görünür. Finder’dan tarayıcıya dönüldüğünde panel durumu hemen kontrol eder.

Mac ajanı ilk kullanımda bu Mac’te kurulu olan önerilen uygulamaları seçili getirir.
Listeye VS Code, ChatGPT, Terminal, tarayıcılar, iletişim, geliştirme ve macOS
yardımcı araçları dahildir. Seçimler
**İzlenecek uygulamaları seç** ekranından düzenlenir ve bu Mac’te saklanır.
Ekran standart uygulama klasörlerindeki uygulamaları simgeleriyle listeler.
**Kurulu uygulamaları ekle** bu listeden en fazla 100 uygulamaya kadar toplu seçim
yapar. Listede görünmeyen uygulamalar **Finder’dan ekle** ile seçilebilir.
Paneldeki **Uygulama ara** alanı izlenen uygulamaları ve açılış geçmişindeki
uygulamaları ada veya paket kimliğine göre süzer. Panele bağlandıktan
sonra seçili bir uygulamayı tamamen kapatıp yeniden aç. Panelin sağ üstünde
**Normal** bildirimi belirir ve olay **Uygulamalar** bölümüne eklenir. 1.10 ve
sonraki ajan sürümlerinde seçilen uygulamalar ilk açılış olayı gelmeden de bu
bölümde görünür. Uygulama ikonları açılış geçmişini filtreler.
1.11 ve sonraki ajan sürümleri seçilen uygulamaların macOS simgelerini panele
PNG olarak gönderir. Simge alınamazsa uygulama adının baş harfi gösterilir.
Paneldeki zil dosya ve uygulama olaylarını aynı listede gösterir.
**İncelemeyi aç**, uygulamanın adını, paket kimliğini ve açılış zamanını analist
sohbetine taşır. Takip macOS’un AppKit açılış bildirimini gönderebildiği
uygulamaları kapsar.

Seçilen dosya bir JSON dosyasıysa ve izlenen iki izinli alanı içeriyorsa panel
`tema` ve `audit_enabled` farklarını da gösterir. Denetim ayarı açıldığında veya
kapatıldığında **İncele** görünür. Yalnızca tema değiştiğinde **Normal** görünür.
Bu kural yalnızca dosyadaki değişikliği değerlendirir.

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

SwiftUI, dosya seçimi, eşleştirme ve menü çubuğu izlemesi için yerel bir macOS arayüzü sağlar. 1.14 sürümüyle eklenen menü çubuğu penceresi (`MenuBarExtra`), yerel Darwin/Foundation API’leriyle anlık RAM, CPU, disk boş alanı, termal durum ve çalışma süresini salt okunur olarak gösterir; ana pencere kapatıldığında ajan menü çubuğunda çalışmaya devam eder. 1.19 sürümüyle fiziksel dış ağ arayüzlerinden (`en*`, `pdp_ip*`; sanal köprü/tünel çift sayımı ve uyku/sıfırlama korumasıyla) saniyelik ağ indirme/yükleme hızı ve sistem kaynakları (RAM, CPU, disk, termal durum) hem menü çubuğunda hem de web panelindeki **Sistem & Ağ** sekmesinde canlı grafikle izlenir; 60 saniyelik kayan taban çizgisinin en az 3 katına çıkan ve 2 saniye süren yüksek trafik (yükleme ≥ 400 KB/s veya indirme ≥ 1,5 MB/s) yakalandığında `nettop -t external` (yalnızca dış ağ trafiği, yeni başlayan süreçler dahil) ve `lsof` (TCP ve bağlı UDP/QUIC uç noktaları) ile sorumlu süreçler, PID ve hedef IP/portlar toplanır. Sunucu olayları 3 kademede sınıflandırır: bilinen tarayıcı/sistem trafiği (`NET-WEB-01` → **Normal**), bilinen yapay zekâ/geliştirici/masaüstü uygulamaları (`NET-APP-01` → **Uygulama**), komut satırı araçları (`NET-PROC-01`), standart dışı portlar (`NET-PORT-01`) veya bilinmeyen süreçler (`NET-EXFIL-01`) ise kırmızı **İncele** bildirimi açar ve süreç tablosu, ağ kanıt haritası, özel ağ analisti promptu + NIST CSF 2.0 `DE.CM-01` kaynağıyla incelenir. CryptoKit ile
seçilen dosyanın SHA-256 özeti yaklaşık bir saniyede bir hesaplanır. İlk okuma
başlangıç değeridir. Değişen özet için dosya adı ve olay kimliği loopback üzerinden
gönderilir. İzinli alanları içeren JSON dosyaları için bu iki alanın önceki ve güncel
değerleri de gönderilir. Dosyanın tam içeriği, özeti ve yolu Mac uygulamasında kalır.
Ayar dosyasının değiştiği gözlemlenebilir. Değişikliği yapan kullanıcı veya süreç
hakkında çıkarım yapmak için başka kanıt gerekir.

Bir hesap bir Mac uygulamasını eşleştirebilir. Son 200 dosya ve uygulama uyarısı sunucunun belleğinde
tutulur. **Bağlantıyı kaldır** bu uyarıları temizler ve cihaz belirtecini iptal eder.
Sunucu yeniden başlatıldığında eşleştirme tekrarlanır. Asistana gönderilen uyarı
mevcut sohbet kaydının parçası olarak saklanabilir. Tarama aralığı içinde değişip
eski içeriğine dönen kısa değişiklikler kaçırılabilir.

## Güvenlik günlükleri ve şüpheli olaylar

Mac ajanı bağlı ve güvenlik denetimi etkin olduğu sürece panel, macOS’un yerleşik
`log show` komutunu 30 saniyede bir sabit filtreyle çalıştırır. **Günlükler**
ekranında son okuma zamanı, kayıt geçmişi ve şüpheli olaylar görünür. Geçmiş
yerel SQLite veritabanında hesap ve cihaz kimliğiyle saklanır. 30 günlük süre
ve hesap başına 20.000 kayıt sınırı toplama sırasında uygulanır.

**Günlüklere sor** zaman aralığı, kaynak ve şüpheli olay filtrelerini destekler.
“Son 2 saatte Gatekeeper uyarısı var mı?” sorusu kayıtlı olayları sorgular.
Bir uyarının **Kanıt haritasını aç** düğmesi, kuralı tetikleyen üç kayıtla
ilgili resmi Apple dokümanını gösterir. Uygulama açılışları kendi izleme
geçmişinde **Normal** olarak görünür.

**Sohbette incele**, seçilen günlük uyarısını Analist Sohbeti'ne taşır. Burada
gönderilen sorular uyarı kayıtları, ilgili Apple dokümanı ve NIST CSF izleme
başlığıyla birlikte yerel Ollama'ya gider. Dosya değişikliği, uygulama açılışı
ve güvenlik denetimi hakkındaki sohbet sorularını da Ollama yanıtlar.
