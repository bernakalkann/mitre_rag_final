# P0 doğrulama sonuçları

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
