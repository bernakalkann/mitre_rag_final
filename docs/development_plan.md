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
- **Günlükler** ekranı eşleştirilmiş ve güvenlik denetimi etkin Mac üzerinden `syspolicyd`, `com.apple.alf` ve `com.apple.ALF.ApplicationFirewall` kayıtlarını okur. Panel 30 saniyede bir son 15 dakikayı tarar. **Son 15 dakikayı oku** elle yenileme seçeneğidir.
- Kayıtlar SQLite’ta hesap ve cihaz bazında saklanır. Tekrar okunan kayıtlar birleştirilir. Geçmiş son 30 gün ve hesap başına en fazla 20.000 kayıtla sınırlıdır. Bir sistem okuması en yeni 1.000 kayıtla sınırlıdır.
- Türkçe günlük soruları süre, kaynak ve şüpheli olay filtrelerine dönüştürülür. Sorgu kayıtlı veriden toplamları ve en yeni eşleşmeleri gösterir.
- İki kural aynı cihazda beş dakika içindeki üç ayrı güvenlik duvarı gelen bağlantı engelini veya üç ayrı uygulama değerlendirmesi reddini **Şüpheli olay** olarak gösterir. Eşleşmeler bir saldırının gerçekleştiğini tek başına kanıtlamaz.
- Şüpheli olayın kanıt haritası tetikleyen macOS kayıtlarını, kuralı ve ilgili Apple dokümanını birbirine bağlar.
- Analist Sohbeti, seçili dosya değişikliği, uygulama açılışı, güvenlik denetimi veya günlük uyarısının kanıtını ilgili kaynaklarla birlikte yerel Ollama’ya gönderir. Güvenlik duvarı uyarısında panel kayıt sayısını ve zaman farkını ölçer. Ollama, kullanıcı denemeleriyle kayıtları eşleştirmek için incelenebilecek ek kanıtı önerir.

Gerçek macOS güvenlik duvarı kayıtlarıyla `LOG-FW-01` uyarısı ve ilgili Ollama incelemesi doğrulandı. Otomatik toplama, kalıcı geçmiş, sorgulama ve ilişkilendirme için otomatik testler de çalıştırıldı.

## P2 · Nihai teslim

### Planlanan özellik · Codex oturumunda proje değişikliklerini inceleme

Mevcut Mac ajanının dosya takibi, kullanıcının seçtiği yerel Git projesinde başlatıp bitirdiği bir çalışma oturumuna genişletilecek. Uygulama açılış bildirimi tek başına proje üzerinde hangi işlemlerin yapıldığını göstermediği için inceleme, gözlenen dosya değişikliklerinden başlayacak.

1. **Oturum başlatma.** Kullanıcı Mac ajanında projeyi seçip bir çalışma oturumu başlatır. Başlangıç durumu o andaki çalışma kopyasından alınır. Oturumdan önce yapılmış ve henüz commit edilmemiş değişiklikler başlangıç durumunun parçasıdır.
2. **Değişiklik takibi.** Ajan eklenen, düzenlenen ve silinen dosyaları ilk gözlem zamanı ve oturum kimliğiyle kaydeder. Okunabilen metin dosyalarında eklenen ve kaldırılan satırlar gösterilir. `.env` ve dışarıda bırakılan dosyaların içeriği kayda alınmaz. Yetkilendirme, uyarı kuralları ve log saklama gibi önceden belirlenmiş alanlara dokunulduğunda **İncele** etiketi gösterilir.
3. **Olay ekranı ve kanıt haritası.** Panel dosya listesi, satır farkı ve zaman çizelgesi sunar. Kanıt haritası oturumu, dosyayı ve değişen satırları birbirine bağlar. Kapanan oturumların kayıtları daha sonra açılabilir.
4. **Analist Sohbeti.** **Sohbette incele** düğmesi oturumun seçilen kanıtlarını otomatik aktarır. “Hangi dosyalar değişti?” sorusu doğrudan kayıttan yanıtlanır. “Bu değişiklik güvenlik uyarılarını nasıl etkiler?” gibi yorum soruları, ilgili satır farkları ve varsa referanslarla RAG üzerinden yanıtlanır.

İlk sürüm dosya değişikliğini **oturum sırasında gözlenen değişiklik** olarak gösterir. Aynı anda başka bir uygulama veya kullanıcı da dosyayı düzenleyebileceği için Codex’e atıf ancak dosya değişikliğini Codex’e bağlayan doğrulanmış bir işlem kaydıyla yapılır. ATT&CK önerisi, gözlenen bir güvenlik davranışını destekleyen kanıt varsa sunulur.

### Doğrulama ve teslim

- Oturum öncesindeki değişikliklerin yeni oturuma yazılmadığını, dosya ekleme/düzenleme/silme durumlarını, hariç tutulan dosyaları ve kayıtların yeniden açılabildiğini doğrula.
- Aynı oturum kanıtı, model ve sorularla RAG’li ve RAG’siz cevapları karşılaştır. Doğru dosyaya ve satıra işaret etme, kaynak desteği, kanıtsız iddialar ve yanıt süresini kaydet.
- Güvenlik raporunu, performans ve güvenlik testlerini, hata yönetimini ve teknik dokümantasyonu tamamla.
- Nihai demoda MITRE-RAG deposunda bir oturum başlat, Codex ile küçük bir arayüz ve test değişikliği yap, ardından **Sohbette incele** üzerinden “Bu oturumda tespit kurallarına dokunuldu mu?” sorusunu göster.
