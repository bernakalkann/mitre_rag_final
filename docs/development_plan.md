# MITRE-RAG geliştirme planı

## P0 · İlk danışman demosu

- İzinli, salt okunur macOS ajanı, bağlantı, heartbeat ve tekrar tarama.
- Güvenlik duvarı, FileVault, Gatekeeper, SIP ve Uzaktan Oturum Açma kontrolleri.
- Önceki ve güncel sonuçlar, kalıcı bulgular ve gerçek ayar değişiklikleri.
- Kural tabanlı sınıflandırma ve güvenli duruma geçen bulguların çözülmesi.
- Gerçek cihaz kanıtından resmi Apple dokümanlarına ulaşan yerel RAG.
- Gerçek macOS üzerinde uçtan uca test ve danışman demosu.

## P1 · İkinci danışman görüşmesi

- Mac ajanında 100 uygulamaya kadar seçim yapılabilir. Kurulu uygulamalar topluca eklenebilir. Panel, uygulamaları macOS simgeleri ve arama alanıyla gösterir. Seçili bir uygulama açıldığında bildirim görünür ve olay uyarı geçmişine eklenir.
- Güvenlik Denetimi ekranındaki günlük okuması, panelin çalıştığı eşleştirilmiş Mac’te son 15 dakika içindeki `syspolicyd` ve `com.apple.alf` kayıtlarını en yeni kayıt başta olacak şekilde listeler. Aynı Mac’te çalışan panel macOS’un yerleşik `log show` aracını salt okunur ve sabit bir filtreyle çağırır. Bu ilk adım günlük erişimini ve kayıt kapsamını doğrulamak için elle tetiklenir. Panel günlük kayıtlarını saklamaz.
- Güvenlik olay geçmişini genişletme ve erişilebilir güvenlik günlüklerini toplama.
- Doğal dilde doğrulanmış, salt okunur olay sorgulama.
- Toplanabilen olayları sınırlı kurallarla ilişkilendirme.
- Kanıt haritasını gerçek olay ve kaynak ilişkileriyle besleme.

## P2 · Nihai teslim

- Aynı kanıt, model ve sorularla RAG kullanılan ve kullanılmayan sistemi karşılaştırma.
- Güvenlik raporu, performans ve güvenlik testleri, hata yönetimi.
- Teknik dokümantasyon ve nihai sunum.

P1’de Mac ajanının ikonlu uygulama seçimi, panel bildirimi ve ilk günlük okuma ekranı eklendi. 3 Aralık 2026’da gerçek Mac üzerinde Notlar ve Anımsatıcılar açılışları iki ayrı bildirim ve geçmiş kaydı olarak doğrulandı. Uygulama kaydı incelemede cihaz verisiyle gösterildi. macOS günlük okuması panelde 50 kayıt döndürdü. Günlükleri kalıcı olay geçmişine alma, doğal dilde sorgulama ve olayları kanıt haritasına bağlama geliştirilecek.
