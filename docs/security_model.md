# P0 güvenlik modeli

- Panel, ajan ve Ollama localhost üzerinde çalışır. Eşleştirme kodu tek kullanımlıdır. Ajan raporları cihaz belirteciyle doğrulanır. Tarama ve inceleme işlemleri oturum açmış hesaba bağlanır.
- Ajan güvenlik ayarlarını kullanıcının ilgili seçeneği açmasıyla okur. Sabit salt okunur komutlar çalıştırır. Ajan, parola, klavye girdisi, ekran görüntüsü veya sistem günlüğü toplamaz.
- Sistem aracı açık bir sonuç vermediğinde izin gereksinimi, hata veya belirsizlik kaydedilir. Bir kontrol okunamadığında önceki açık bulgu korunur.
- Güvenlik duvarı, FileVault, Gatekeeper ve SIP için beklenen durum açık. Uzaktan Oturum Açma için varsayılan inceleme kuralı, hizmetin etkin olduğu durumdur. Bu kurallar yapılandırma değerlendirmesi üretir.
- Ajan, yalnızca ilgili ve ayrıştırılmış kontrol çıktısını iletir. SSH alternatif kontrolü açık bir launchd durumu bulunursa sonuç üretir.
- Kanıt SQLite'tan hesap ve cihaz kimliğiyle alınır. Ollama'ya yalnızca seçilen kontrol ile yerel katalogdaki kaynaklar gönderilir. Modelin sistem komutu veya ayar değiştirme erişimi yoktur. Model hatasında ölçüm ekranda kalır ve hata ayrıca gösterilir.
- Cihaz kimliği uygulamanın yerel ayarlarında üretilen UUID'dir. Donanım seri numarası kullanılmaz. Geliştirme veritabanı ve uygulama paketi Git dışında tutulur.
