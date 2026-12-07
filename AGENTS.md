# MITRE-RAG bitirme projesi

- Commitleri mantıksal aşamalarla gruplandır; mesajları Türkçe yaz (haftalık görevlerde "N. hafta - Haftanın konusu: yapılan iş", canlı güvenlik denetimi aşamalarında "P1: ..." / "P2: ..." biçiminde).
- Kapsamın esas kaynağı: MITRE_RAG_14_Haftalik_Plan_Tablolu_Guncel_Bernanur_Kalkan.pdf ve ek canlı güvenlik denetimi planı (`docs/development_plan.md`).
- 14 haftalık planda ilk 10 hafta tamamlandı; test ve sunum için erken demo arayüzleri (Kanıt Masası web arayüzü ve Streamlit) hazır.
- Güncel çalışma önceliği P0 → P1 → P2 canlı güvenlik denetimi hattıdır: P0 ve P1 tamamlandı, sıradaki çalışma P2'dir (çalışma oturumunda proje değişikliklerini inceleme ve RAG'li/RAG'siz karşılaştırma). 11–14. haftalar (30–40 etiketli senaryo, Recall@K/MRR vb.) ikincil önceliktedir.
- Staj yönergesi teknik referanstır; oradaki zorunlulukları bu projenin zorunlulukları sayma.
- TÜBİTAK formunu bu çalışmanın kapsam kaynağı olarak kullanma.
- Staj deposuna ve görünürlüğüne müdahale etme. Yeni çalışma bernakalkann/mitre_rag_final içindir.
- Gerçek modelle denenmeyen adımları tamamlanmış veya başarılı olarak raporlama.
- Testlerdeki sentetik vektörler veya taklit edilmiş (stub) model yanıtları gerçek embedding/başarı ölçümü kanıtı değildir.
- .env, hesap bilgileri, `data/private/`, `ozel_notlar/`, staj yönergesinin PDF'si ve kişisel belgeleri public repoya ekleme.
- Veri sürümü, SHA-256, model revizyonu ve deney ortamını kaydet.
- Kapsamı veya teknoloji seçimini değiştirirken belgelerde gerekçesini açıkla.
- README yalnızca 14 haftalık plandaki proje kapsamını, ek canlı güvenlik denetimi aşamalarını ve görevlerin durumunu anlatsın.
- Danışman görüşmesi, kişisel çalışma soruları ve prova notlarını README'ye veya public repoya ekleme; ozel_notlar/ altında tut.
- Doğrulama (Python 3.12 sanal ortamı, `$HOME/Desktop/projects/mitre-rag/.venv/bin/python`): `python -m unittest discover -s tests -v`.
