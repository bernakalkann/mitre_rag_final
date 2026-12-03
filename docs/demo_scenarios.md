# Canlı demo

## Başlatma

Mevcut panel Terminal'de çalışıyorsa o Terminal'de Ctrl+C ile durdur. Proje kökünde, bağımlılıkların kurulu olduğu ortamda şu komutları çalıştır.

```sh
sh scripts/build_mac_companion.sh
python -m uvicorn web.server:app --host 127.0.0.1 --port 8503
```

Bu Mac'te kullanılan Python yolu `$HOME/Desktop/projects/mitre-rag/.venv/bin/python`. Ollama'da `qwen3:8b` hazır olmalı.

## P1 doğrulama akışı

1. Panelden Mac ajanının 1.13 paketini indir ve çalıştır. **İzlenecek uygulamaları seç → Kurulu uygulamaları ekle** ile listeyi doldur. VS Code zaten açıksa önce çalışmalarını kaydet ve uygulamayı kapat.
2. Ajanın güvenlik denetimini etkinleştir, eşleştirme kodunu gir ve panelde **Mac bağlı** durumunu doğrula.
3. **Uygulamalar** görünümündeki simgeleri ve arama alanını kontrol et. Visual Studio Code’u ve Notlar’ı tamamen kapalı durumdan sırayla aç. Bildirimde simge, uygulama adı ve saat görünmeli. **Açılış kaydını göster** düğmesi ilgili uygulamayı ve geçmişini açmalı. Sayfa yenilendiğinde eski kayıtlar yeni bildirim olarak tekrar görünmemeli.
4. **Günlükler → Son 15 dakikayı oku** ile macOS günlüklerini çağır. Eşleşen kayıtlarda saat, kaynak ve mesajı kontrol et. Kaynak filtresinden güvenlik duvarını veya uygulama güvenliğini seç. Erişilebilen eşleşme yoksa boş sonuç, sistem günlüğü okunamıyorsa hata mesajı gösterilir.

## P0 doğrulama akışı

1. Safari'de [paneli](http://127.0.0.1:8503/) aç. **Mac bağlantısı → Mac için indir** ile 1.11 sürümünü indir. Eski Mac ajanını kapat ve yeni uygulamayı aç.
2. Yeni eşleştirme kodu al. Ajanın **Mac güvenlik ayarlarını salt okunur denetle** seçeneğini aç, kodu gir ve **Bağlan ve izle**'ye bas.
3. **Güvenlik denetimi → Güvenlik taraması başlat**. Bağlantıyı ve son tarama saatini göster. Beş kontrolün birini açıp **Ajan kanıtı** bölümündeki komutu, çıktıyı ve kuralı göster.
4. Doğrulanmış açık bulguda **RAG ile incele**'ye bas. Sohbetteki cihaz ölçümünü ve Ollama yorumunu ayırt et. Apple kaynağını açıp önerilen doğrulama adımıyla ilişkilendir.
5. Güvenlik duvarı zaten kapalıysa ve açılması senin kullanımına uygunsa Sistem Ayarları → Ağ → Güvenlik Duvarı bölümünde etkinleştir. Panelde tekrar tara. **Kapalı → Açık** geçişini ve bulgunun **Çözüldü** durumunu göster. Bulgu yoksa mevcut güvenli durumu seç ve kaynakla nasıl doğrulandığını anlat.

> “Ajan salt okunur ölçüyor. Kural motoru bulguyu açıyor, RAG ise o ölçüm için resmi kaynağı bulup ne anlama geldiğini ve nereden doğrulanacağını açıklıyor.”

Test ortamında bazı işletim sistemi araçları başlangıç birimi veya yönetici erişimi bilgisi döndürmeyebilir. Hata ve izin ayrımını panelde göster.
