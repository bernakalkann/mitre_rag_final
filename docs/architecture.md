# P0 mimarisi

1. Mac ajanında güvenlik denetimi seçilip eşleştirme kodu girilir. FastAPI kodu tek kullanımlık bir cihaz belirtecine çevirir.
2. Swift/AppKit ajanı beş salt okunur kontrolü çalıştırır. Mevcut üç saniyelik heartbeat üzerinde tarama isteğini alır. İlk taramadan sonra yaklaşık 15 saniyede bir tekrar ölçer.
3. Sunucu ölçümleri cihaz ve hesap kimliğiyle SQLite'a kaydeder. Aynı sonucu tekrar bildirmez. Geçmiş durumu saklar, bulguyu kurala göre açar veya çözer.
4. Denetim paneli bağlantıyı, son tarama zamanını, ölçülen durumları ve kaydedilen geçişleri gösterir. Dosya ve uygulama bildirimleri mevcut Uyarılar sekmesindedir.
5. RAG ile incele düğmesi sohbeti seçilen ölçümle açar. Sunucu hesaba ait kaydı SQLite'dan okur. Kontrol kimliği ve soru ile Apple doküman özetlerini sıralar, en çok iki parçayı gerçek cihaz kaydıyla yerel Ollama'ya iletir. Kaynak kimliği ve seçilen alıntı doğrulanır.

macOS yapılandırma kontrolünde Apple kaynakları kullanılır. Genel olay metni analizindeki MITRE ATT&CK, NIST, embedding ve hibrit arama akışı mevcut servis üzerinden çalışmaya devam eder. Yapılandırma gözlemine ATT&CK tekniği atanmaz.

[Plan](development_plan.md) · [Güvenlik modeli](security_model.md) · [Kaynaklar](references.md)
