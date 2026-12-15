# Canlı demo

## Başlatma

Mevcut panel Terminal'de çalışıyorsa o Terminal'de Ctrl+C ile durdur. Proje kökünde, bağımlılıkların kurulu olduğu ortamda şu komutları çalıştır.

```sh
sh scripts/build_mac_companion.sh
python -m uvicorn web.server:app --host 127.0.0.1 --port 8503
```

Bu Mac'te kullanılan Python yolu `$HOME/Desktop/projects/mitre-rag/.venv/bin/python`. Ollama'da `qwen3:8b` hazır olmalı.

## P1 doğrulama akışı

1. Panelden Mac ajanının 1.19 paketini indir ve çalıştır. **İzlenecek uygulamaları seç → Kurulu uygulamaları ekle** ile listeyi doldur. Uygulama penceresi kapatılsa da menü çubuğundaki kalkan simgesinden ve web panelindeki **Sistem & Ağ** sekmesinden anlık RAM, CPU, disk, canlı ağ grafiği ve termal durumu izleyebilirsin. Yüksek ağ trafiğinde tarayıcı hız testi (`fast.com` vb.) **`Normal · NET-WEB-01`** olarak kaydedilirken, Terminal üzerinden yapılan yüksek aktarımlar (`curl` vb.) veya standart dışı port/bilinmeyen süreçler 2 saniye içinde canlı grafikte işaretlenir ve sorumlu süreç/PID/hedef port kanıtıyla kırmızı **`İncele`** bildirimi üretir. VS Code zaten açıksa önce çalışmalarını kaydet ve uygulamayı kapat.
2. Ajanın güvenlik denetimini etkinleştir, eşleştirme kodunu gir ve panelde **Mac bağlı** durumunu doğrula.
3. **Uygulamalar** görünümündeki simgeleri ve arama alanını kontrol et. Visual Studio Code’u ve Notlar’ı tamamen kapalı durumdan sırayla aç. Bildirimde simge, uygulama adı ve saat görünmeli. **Açılış kaydını göster** düğmesi ilgili uygulamayı ve geçmişini açmalı. Sayfa yenilendiğinde eski kayıtlar yeni bildirim olarak tekrar görünmemeli.
4. **Günlükler** ekranında son otomatik okuma saatini ve kayıt geçmişini kontrol et. **Son 15 dakikayı oku** ile elle yenileyebilirsin.
5. **Günlüklere sor** alanına “Son 15 dakikada güvenlik duvarı kayıtları var mı?” yaz. Sonuçtaki kaynak, süre ve kayıt sayısını kontrol et. Aynı hesabı yeniden açtığında kayıt geçmişi erişilebilir kalır.
6. **Şüpheli olaylar** listesinde bir eşleşme varsa **Kanıt haritasını aç** ile gerekçeyi, üç macOS kaydını ve Apple kaynağını göster. Uyarı yoksa arayüz bunu açıkça gösterir. Canlı kayıtların eşleşmesini beklemeden kuralı kontrol etmek için `python -m unittest discover -s tests -p 'test_security_events.py' -v` çalıştır. Bu testler örnek kayıt kullanır.

## P0 doğrulama akışı

1. Safari'de [paneli](http://127.0.0.1:8503/) aç. **Mac bağlantısı → Mac için indir** ile güncel sürümü (1.19) indir. Eski Mac ajanını kapat ve yeni uygulamayı aç.
2. Yeni eşleştirme kodu al. Ajanın **Mac güvenlik ayarlarını salt okunur denetle** seçeneğini aç, kodu gir ve **Bağlan ve izle**'ye bas.
3. **Güvenlik denetimi → Güvenlik taraması başlat**. Bağlantıyı ve son tarama saatini göster. Beş kontrolün birini açıp **Ajan kanıtı** bölümündeki komutu, çıktıyı ve kuralı göster.
4. Doğrulanmış açık bulguda **RAG ile incele**'ye bas. Sohbetteki cihaz ölçümünü ve Ollama yorumunu ayırt et. Apple kaynağını açıp önerilen doğrulama adımıyla ilişkilendir.
5. Güvenlik duvarı zaten kapalıysa ve açılması senin kullanımına uygunsa Sistem Ayarları → Ağ → Güvenlik Duvarı bölümünde etkinleştir. Panelde tekrar tara. **Kapalı → Açık** geçişini ve bulgunun **Çözüldü** durumunu göster. Bulgu yoksa mevcut güvenli durumu seç ve kaynakla nasıl doğrulandığını anlat.

> “Ajan salt okunur ölçüyor. Kural motoru bulguyu açıyor, RAG ise o ölçüm için resmi kaynağı bulup ne anlama geldiğini ve nereden doğrulanacağını açıklıyor.”

Test ortamında bazı işletim sistemi araçları başlangıç birimi veya yönetici erişimi bilgisi döndürmeyebilir. Hata ve izin ayrımını panelde göster.
