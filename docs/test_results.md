# Doğrulama sonuçları

## P1 doğrulama sonuçları

**Ortam** macOS Apple Silicon, Python 3.12.13 (`$HOME/Desktop/projects/mitre-rag/.venv/bin/python`), 23 Aralık 2026.
**Apple kaynak kataloğu** P0/P1, SHA-256 `5ef5905b94bb695c4b63f9fd5ff039cd7d8fc584f9bbcb6d6e3cb9f72a4da3c1`.

- `python -m unittest discover -s tests -v` ile tam otomatik test paketi çalıştırıldı: **68/68 test geçti** (P0'daki 55 testten 68 teste yükseldi).
- P1 kapsamında eklenen veya genişletilen otomatik testler şunları doğrular:
  - `tests/test_security_events.py` (7 test): `com.apple.alf` ve `com.apple.ALF.ApplicationFirewall` alt sistemlerinin toplanması, yineleyen kayıtların tekilleştirilmesi, 5 dakika içinde 3 engelleme/ret eşiğiyle `LOG-FW-01` ve `LOG-GK-01` kural tetiklemesi, cihaz ve hesap ayrımı, 30 günlük süre sonu temizliği, Türkçe günlük sorgu filtreleri, 30 saniyelik arka plan toplayıcısı, eşleştirme değişiminde yarım kalan okumanın reddi ve yalıtılmış demo akışı.
  - `tests/test_live_evidence.py`: 100 uygulamaya kadar envanter/simge aktarımı, artımlı yoklama ve anormal ağ trafiği bildirimi (`network_spike`) doğrulama/tekilleştirme/inceleme akışı.
  - `tests/test_security_audit.py`: Günlük okumanın eşleştirilmiş ve denetimi açık cihaz gerektirmesi, boş kayıt ile okuma hatası ayrımı.
  - `tests/test_service.py`: Canlı dosya, uygulama, ağ trafiği artışı (`DE.CM-01`, 3 kademeli sınıflandırma, ikincil baskın/tetikleyici süreç tutarlılığı) ve günlük incelemelerinde kaynak doğrulamalı Ollama çağrısı ve hata yönetimi.
- Ön yüz JavaScript dosyaları (`web/static/*.js`) `node --check` sözdizimi kontrolünden geçti. Mac ajanı (`desktop/LiveEvidence.swift`, `desktop/SecurityAudit.swift`, `desktop/SystemMetrics.swift`, v1.19) `sh scripts/build_mac_companion.sh` ile hatasız derlenip yerel imzalandı.
- **Canlı ağ anomalisi doğrulaması (23 Aralık 2026, gerçek macOS + v1.19):**
  - `nettop` komutuna `-n` (ters DNS kapatma) eklendikten ve uzun akışlarda anlık görüntü tazelemesi düzeltildikten sonra 3 kademenin tamamı canlı olarak doğrulandı:
    - **Normal (`NET-WEB-01`):** Safari (`com.apple.WebKit.Networking`, PID 17155) indirme (`4,4 MB/s`) ve yükleme (`1,7 MB/s`) trafiği mavi **Normal** olarak kaydedildi, yanlış kırmızı uyarı üretmedi.
    - **Uygulama (`NET-APP-01`):** Masaüstü/yapay zekâ süreci (`language_server`, PID 18568, `566 KB/s → 172.217.118.4:443`) **Uygulama** kademesinde sınıflandırıldı.
    - **İncele (`NET-PROC-01`):** Terminal `curl` indirmesi (`PID 20273`, `1,9 MB/s → 78.46.170.2:443`) ve yüklemesi (`PID 20311`, `2,2 MB/s → 162.159.140.220:443`, tabanın `79,6×` katı) kırmızı **İncele** bildirimiyle yakalandı; süreç/hedef tablosu, `DE.CM-01` kanıt haritası, menü çubuğu telemetrisi ve yerel Ollama (`qwen3:8b`) inceleme yanıtı doğrulandı.
- **Kapsam notu:** Otomatik testler deterministik regresyon doğrulaması için örnek/sentetik günlük kayıtları ve taklit edilmiş (stub) model yanıtları kullanır; bu testler gerçek model doğruluk ölçümü kanıtı değildir. Gerçek macOS güvenlik duvarı kayıtlarıyla `LOG-FW-01` uyarısı, dayanak kayıtlarının gösterimi ve yerel Ollama (`qwen3:8b`) incelemesi P1 canlı doğrulama oturumunda tamamlanmıştır (`README.md`, `docs/development_plan.md`).

## P0 doğrulama sonuçları

**Ortam** macOS Apple Silicon, yerel FastAPI ve Ollama, 30 Kasım 2026.
**Model** `qwen3:8b`, revizyon `500a1f067a9f782620b40bee6f7b0c89e17ae61f686b92c24933e4ca4b2b8b41`.
**Apple kaynak kataloğu** P0, 30 Kasım 2026. SHA-256 `5ef5905b94bb695c4b63f9fd5ff039cd7d8fc584f9bbcb6d6e3cb9f72a4da3c1`.

| Kontrol | Gerçek macOS sonucu |
|---|---|
| Güvenlik duvarı | Kapalı. FW-01 kapsamında açık bulgu. |
| Gatekeeper | Açık. |
| SIP | Açık. |
| FileVault | Başlangıç birimi komut tarafından tanımlanamadı. |
| Uzaktan Oturum Açma | Sistem aracı yönetici erişimi istedi. Açık bir launchd durumu dönmedi. |

- 55 otomatik test geçti. Geçiş testi kapalı → okunamadı → açık durumlarını test verisiyle doğruladı. Açık bulgu erişim hatasında korundu ve güvenli sonuca geçince çözüldü.
- Gerçek Mac verisi, aynı Swift ajan kodu test çalışma biçiminde çalıştırılarak ayrı yerel sunucuya gönderildi. Webden gelen yeniden tarama isteği alındı, tekrar ölçümün saati değişti ve sabit durumda yeni olay oluşmadı.
- Tarayıcıdan **RAG ile incele** düğmesiyle gerçek güvenlik duvarı ölçümü sohbete taşındı. Ollama'nın Apple kaynaklı yanıtı doğrulandı. Sayfa yeniden yüklendiğinde sohbet ve kaynaklar yeniden açıldı.
- Ayrı bir uygulama başlangıcında ölçümler ve tarayıcıda oluşturulan sohbet SQLite'tan tekrar okundu.
- Fiziksel Mac üzerinde güvenlik ayarları salt okunur tutuldu. Gerçek kapalı → açık geçişi sunum provasına bırakıldı.
