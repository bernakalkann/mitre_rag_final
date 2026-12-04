# MITRE-RAG

## Projenin amacı ve kapsamı

Bu bitirme projesi, kullanıcı tarafından girilen bir siber güvenlik olayı açıklamasını MITRE ATT&CK Enterprise teknikleriyle eşleştiren bir uygulama geliştirmeyi amaçlar. Sistem, ilgili teknikleri ATT&CK kodları ve kaynaklarıyla gösterecek; yerel bir dil modeli yardımıyla kısa açıklamalar oluşturacaktır.

Araştırma sorusu, anlamsal arama ile anahtar kelime ve anlamsal aramayı birleştiren hibrit yaklaşımın doğruluk ve yanıt süresi bakımından nasıl farklılaştığıdır. İki yöntem aynı etiketli örnekler üzerinde Recall@K, MRR ve yanıt süresiyle karşılaştırılacaktır.

14 haftalık çalışma planındaki temel kapsam:

- MITRE ATT&CK Enterprise STIX/JSON verisini okuma ve işleme.
- Doğal dilde güvenlik olayı açıklaması alma.
- Teknik açıklamalarından embedding üretme ve anlamsal arama yapma.
- BM25 ile anahtar kelime tabanlı arama geliştirme.
- Anlamsal arama ve BM25 sonuçlarını hibrit aramada birleştirme.
- Yerel LLM ile teknik kodu ve kaynaklara dayanan kısa açıklama sunma.
- Streamlit ile basit bir demo arayüzü hazırlama.
- Farklı teknikleri temsil eden 30–40 etiketli örnek üzerinde yöntemleri karşılaştırma.

Zaman kalırsa reranking, örnek logların daha ayrıntılı analizi, gelişmiş metadata filtreleme ve alt tekniklerin ayrıca değerlendirilmesi ele alınacaktır. Gerçek zamanlı SIEM entegrasyonu, sıfırdan model eğitimi, gerçek sistemlere saldırı uygulanması ve geniş ölçekli üretim ortamı kurulumu kapsam dışındadır.

## Tamamlanan görevler

İlk 10 haftanın görevleri tamamlandı. Temel RAG akışı gerçek ATT&CK verisi, embedding modeli ve yerel LLM ile çalıştırıldı. ATT&CK için BM25 ve hibrit arama eklendi ve üç arama yöntemi aynı örnek sorgularla karşılaştırıldı.

| Hafta | Görev | Hazırlanan çıktı | Durum |
|---|---|---|---|
| 1 | MITRE ATT&CK yapısını inceleme | [Kavram notları ve proje tanımı](docs/01_kavramlar_ve_proje.md) | Tamamlandı |
| 2 | RAG ve bilgi erişimi temellerini inceleme | [Kısa literatür özeti](docs/02_literatur.md) | Tamamlandı |
| 3 | Gereksinimleri belirleme ve mevcut kodu inceleme | [Gereksinimler ve teknik durum notu](docs/03_gereksinimler_ve_inceleme.md) | Tamamlandı |
| 4 | Teknoloji seçimi ve sistem mimarisini hazırlama | [Mimari ve teknoloji listesi](docs/04_mimari.md) | Tamamlandı |
| 5 | ATT&CK veri yapısını inceleme | [Veri modeli](docs/05_veri_modeli.md) ve [örnek kayıtlar](evidence/sample_records.json) | Tamamlandı |
| 6 | Ortam ve veri hazırlığını yapma | [Çalışan veri işleme adımı](docs/06_ortam_ve_veri.md) | Tamamlandı |
| 7 | Embedding üretme ve benzerlik aramasını geliştirme | [Anlamsal arama modülü](docs/07_anlamsal_arama.md) ve [demo çıktıları](evidence/demo_summary.json) | Tamamlandı |
| 8 | Aday tekniklerden temel yanıt akışını oluşturma | [İlk uçtan uca RAG demosu](docs/08_temel_rag.md) ve [gerçek çıktı](evidence/week08_rag_demo_tr.json) | Tamamlandı |
| 9 | BM25 ile anahtar kelime araması | [BM25 ve hibrit arama notları](docs/09_10_bm25_ve_hibrit_arama.md) | Tamamlandı |
| 10 | Hibrit arama ve ilk karşılaştırma | [Dört sorgunun karşılaştırma çıktısı](evidence/week10_retrieval_comparison.json) | Tamamlandı |

### Erken demo arayüzü

Test ve gösterim için 11. haftadaki basit arayüzün ilk sürümü öne alınmıştır.
**Kanıt Masası** web arayüzü ve Streamlit üzerinden ATT&CK için anlamsal arama,
BM25, hibrit arama ve kaynaklı açıklama seçilebilir. İki arayüz aynı Python
analiz servisini çağırır. Kanıt Masası başlangıç ekranındaki örnek kartlar olay
metnini forma yükler.

Hazır indeks ve model önbelleği bulunan ortamda repo kökünden:

```sh
python -m pip install -r requirements.txt
python -m uvicorn web.server:app --host 127.0.0.1 --port 8503
```

Kanıt Masası [8503](http://127.0.0.1:8503/) adresinde açılır. Streamlit ekranını
da kullanmak isterseniz onu ayrı bir terminalde varsayılan Streamlit portuyla başlatın:

```sh
python -m streamlit run streamlit_app.py --server.address 127.0.0.1
```

Kaynaklı açıklama için yerel Ollama ve `qwen3:8b` gerekir. Yerel model hata
verdiğinde her iki kaynağın adayları bağımsız olarak gösterilebilir.
İndeks hazırlama adımları [8. hafta belgesindedir](docs/08_temel_rag.md).
Analiz tamamlandığında ekran sonuçlara kayar. Geniş ekranda kanıt paneli
adayların yanında, dar ekranda seçilen satırın altında açılır. JSON çıktısı
iki arayüzde de aynı analiz verisini içerir. Her iki kaynak için ortak aday sınırı
1–10 arasında ayarlanır.

Demo, aynı olay metnini [NIST CSF 2.0 Ek A](https://doi.org/10.6028/NIST.CSWP.29)
içindeki 106 alt kategoride de arar. NIST için kategori adı ve İngilizce sonuç
açıklaması, ATT&CK indeksinde belirtilen çok dilli MiniLM ile vektörlenir. NIST
indeksi ilk aramada CPU üzerinde hazırlanır ve uygulama sürecinin belleğinde
tutulur. İki kaynakta sıralama kosinüs benzerliğiyle ayrı yapılır. Yerel LLM
ATT&CK açıklaması üretir ve NIST adayları kendi kaynak metniyle
gösterilir. JSON çıktısı NIST sürümünü, yerel katalog SHA-256 değerini, model
revizyonunu ve benzerlik skorlarını içerir. NIST her analiz modunda anlamsal
aranır.

## Sonraki görevler

| Hafta | Planlanan çalışma |
|---|---|
| 11 | Yerel LLM ve kullanıcı arayüzü |
| 12 | Doğruluğu kontrol edilmiş etiketli test senaryoları |
| 13 | Recall@K, MRR, yanıt süresi ve hata analizi |
| 14 | Son kontroller, rapor, demo ve sunum |

### Güvenlik denetimi prototipi

P0 gösterimi Mac ajanından alınan gerçek, salt okunur ölçümleri ve Apple
dokümanlarına dayalı yerel RAG incelemesini bir araya getirir.
[Başlatma ve canlı demo](docs/demo_scenarios.md) · [Geliştirme planı](docs/development_plan.md)

## Ek geliştirme planı · Üç haftada canlı güvenlik denetimi

Bu plan, dönem takvimindeki çalışmaları tamamlayan üç geliştirme aşamasını kapsar. Projenin bu bölümünde analist, Mac üzerinde ölçülen bir güvenlik ayarının neden inceleme gerektirdiğini, hangi kaynağın bu yorumu desteklediğini ve sonraki taramada bulgunun çözülüp çözülmediğini aynı olay üzerinden takip eder.

### 1. hafta · P0 · Gerçek cihazdan kaynaklı incelemeye (tamamlandı)

- Kullanıcı Mac ajanını panelle eşleştirir ve güvenlik denetimine izin verir. Ajan güvenlik duvarı, FileVault, Gatekeeper, SIP ve Uzaktan Oturum Açma durumunu salt okunur olarak denetler. Yetki veya ölçüm hatası ayrı gösterilir.
- Panel cihazın önceki ve güncel ölçümlerini saklar. Kural bir bulgu açtığında kullanıcı ilgili ölçümü görebilir. RAG, seçilen bulgu için Apple belgelerinden ilgili bölümleri getirir ve yerel model bu kanıta dayalı açıklama üretir.
- **Canlı gösterim:** Açık bulguyu seç, kaynaklı açıklamayı incele, ilgili ayarı Mac üzerinde güvenli duruma getir ve yeniden tara. Aynı bulgunun **Çözüldü** durumuna geçtiği kullanıcı testinde doğrulandı.

### 2. hafta · P1 · Olay geçmişi ve doğal dilde sorgulama (tamamlandı)

- Mac ajanı seçili uygulamaların açılışını izler. Panel uygulamaları macOS simgeleriyle gösterir ve geçmişe açılış bildirimi ekler.
- **Günlükler** macOS güvenlik kayıtlarını toplar, cihaz ve hesap bazında saklar, zaman ve kaynak filtreleriyle salt okunur doğal dil sorgularını destekler.
- Aynı cihazda tekrarlanan güvenlik duvarı engelleri veya uygulama değerlendirmesi retleri şüpheli olay olarak gösterilir. Kanıt haritası uyarıyı ilgili kayıtlara bağlar. Analist Sohbeti, seçili olay ve kaynaklar üzerinden yerel Ollama ile inceleme yapar.
- **Canlı doğrulama:** Gerçek macOS güvenlik duvarı kayıtlarıyla uyarı üretildi, dayanak kayıtları gösterildi ve olay Ollama ile incelendi.

### 3. hafta · P2 · RAG katkısının ölçümü ve teslim (planlandı)

- Aynı model, olay kanıtı ve soruları kullanarak iki koşulu karşılaştır. Birinde modele yalnız olay kaydını ver, diğerinde getirilen kaynak bölümlerini de ekle. Her soru için beklenen yanıtı ve kabul edilebilir kaynağı önceden belirle.
- Sonuçlarda doğru açıklama, kaynağın iddiayı desteklemesi, dayanaksız iddia ve yanıt süresini kaydet. Eksik ölçüm veya model bağlantı hatası gibi durumları ayrıca test et.
- **Teslim:** Karşılaştırma tablosu, örnek güvenlik raporu, test sonuçları ve tek bilgisayarda tekrarlanabilir jüri demosu.

[Canlı demo adımları](docs/demo_scenarios.md) · [Test sonuçları](docs/test_results.md) · [Aşamaların kapsamı](docs/development_plan.md)
