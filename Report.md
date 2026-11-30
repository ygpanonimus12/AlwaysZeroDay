This research has been conducted within the framework of ethical guidelines. The findings were communicated to the Qoder team on November 6, 2026. A 90-day statutory period has been granted for the company to remediate the identified vulnerabilities. Upon the expiration of this period, this report will be published to inform the public. Presented by YGCODES.

```           YGCODES ALL RİGHT RESERVED  : Project 3044
################################################################################
#                                                                              #
#                     G  İ  Z  L  İ  D  İ  R                                   #
#                                                                              #
#      STRICTLY CONFIDENTIAL — dahili kullanım / internal use only             #
#      Bu dosya tersine mühendislik bulguları içerir; dışarı verilemez.        #
#                                                                              #
################################################################################    
```

# SONUÇ — *:\qqds nedir? (tek dosya özet)

**Cevap (kısa):** Bunlar bir program değil. **Tek bir Windows x64 PE dosyasının "section"larının
ayrı ayrı dosyalara dökülmüş hâli.** Her dosya adı, orijinal PE'nin bir bölüm (section) adıdır.
İçerik tek bir uygulamaya ait: **Electron 42.11.18 / Chrome 148.0.7778.280 tabanlı, statik
linkli dev bir x64 çalıştırılabilir dosya (PDB adı: `electron.exe.pdb`).**

Toplam ~235.330.850 bayt (224 MiB). PE başlıkları (DOS/NT header), import descriptor dizisi ve
gerçek `.rsrc` **dump'ta yok** → eksik (lossy) bir section-dump ile karşı karşıyayız.

---

## 1) Dosya envanteri

| Dosya | Boyut | Entropi | Sıfır % | Ne olduğu (kanıt) |
|---|---|---|---|---|
| `.text` | 185.297.815 | 6.54 | 9.9 | x64 makine kodu. 449.522 fonksiyon (`%94.9` kapsama) |
| `.rdata` | 41.579.248 | 6.46 | 17.5 | Salt-okunur veri: kripto tabloları, metinler, gömülü JS, `.idata`+`.xdata` kuyruğu |
| `.data` | 1.870.848 | 3.06 | 65.7 | RW veri; qword yuvalarının %15.2'si geçerli imaj işaretçisi |
| `.pdata` | 5.394.264 | 6.95 | 1.7 | 449.522 adet `RUNTIME_FUNCTION` (12 baytlık kayıt) |
| `.reloc` | 1.160.052 | 5.48 | 2.8 | 3.124 blok / 567.530 adet DIR64 (tip 10) fixup |
| `.tls` | 2.025 | 0.20 | 97.9 | Neredeyse boş sayfa (TLS dizini gibi görünmüyor) |
| `CERTIFICATE` | 14.832 | 7.62 | 0.8 | `WIN_CERTIFICATE` (dwLength=0x39F0, rev=0x0200, type=2 → PKCS#7) |
| `.rodata` | 4.576 | 4.58 | 27.0 | Sayısal tablolar (8/4/16/64 adımlı değerler) |
| `_RDATA` | 500 | 4.43 | 5.8 | `0x02FFxxxx` formunda 4 baytlık tablo (gruplu) |
| `LZMADEC` | 4.593 | 6.05 | 9.0 | x64 kod parçası (1.427 komut) |
| `malloc_h` | 1.603 | 6.28 | 9.6 | x64 kod parçası = **Chromium PartitionAlloc** |
| `.fptable` | 256 | 0.00 | 100 | Tamamen sıfır |
| `prot` | 147 | 0.00 | 100 | Tamamen sıfır |
| `CPADinfo` | 56 | 0.77 | 89.3 | `"daPC8"` + `01 00 00 00` sihirli kayıt |
| `.rsrc_1` | 35 | 2.74 | 0 | `PADPADDINGXXPADDINGXXPADDING` dolgu metni |

SHA-256 özetleri: `sonuc/raw/s0_hashes.txt`

## 2) Yeniden kurulan bellek haritası (kanıtlı)

- `.text` = RVA `0x1000` → **kanıt:** `.pdata`'daki `BeginAddress` alanları `0x1000`'den başlıyor.
- `.data` = RVA `0xD860000` → **kanıt:** 82 adet `/GS` prologu `[rip+X]` ile `0xD860040` adresine
  gidiyor; `.data+0x40` değeri `0x00002B992DDFA232` = MSVC'nin bilinen varsayılan
  `__security_cookie` sabiti.
- `.rdata` ≈ RVA `0xB0B8000` (±1 sayfa) → **kanıt:** 449.431 unwind-info işaretçisinin tamamı
  `.rdata` aralığına düşüyor; `.reloc` ilk `PageRVA`=`0x0B0DB000`.
- ImageBase = **`0x140000000`** → **kanıt:** `.reloc` yuvalarındaki işaretçiler
  `0x140000000+RVA` biçiminde ve `%69.5`'i imaj aralığına oturuyor (`.text` 338.204, `.rdata` 49.891,
  `.data` 4.344 isabet).
- Toplam sanal boyut ≥ `0x0E0C2000` (`.reloc` en büyük sayfa RVA'sı `0x0E0C1000`).

## 3) Kod (.text) karakteristiği

- Ortalama fonksiyon: p50 = 198 bayt, p99 = 3.379, en büyük = 509.418.
- 3.398 fonksiyon örneğinde 359.530 komut: `mov %34`, `call %6.9`, `lea %6.7`, `cmp %4.8`;
  RIP-göreli operand oranı **%4.51**.
- Prologlar `push rsi / push r15 / push r14 / sub rsp,0x38` → **clang-cl (Chromium varsayılanı)**;
  frame-pointer yok, `/GS` var (83 adet `xor rax,rsp`).
- Dolgu: `0xCC` 4.591.248 bayt (**%2.478**), ≥8'lik `CC` koşusu 300.724 → normal hizalama dolgusu.
- **Paketleme/şifreleme yok:** entropi tüm 177 MB boyunca 6.2–6.9 (packed olsa ~7.9 olurdu);
  UPX/VMProtect/Themida imzası yok; `MZ` 147 kez geçiyor ama **geçerli gömülü PE yok** (0).

## 4) Veri formatları

- `.pdata`: 449.522 × `{Begin,End,UnwindRVA}`; hepsi sıralı, `%99.98` unwind `.rdata` içinde.
- `.reloc`: tamamı tip 10 (DIR64) + 1.434 tip 0 (ABSOLUTE/padding); hedef dağılımı
  `.rdata` 531.742, `.data` 35.358 → ağırlıklı olarak **vtable** düzeltmeleri.
- `.rdata` iç yapısı: `0x00`'dan itibaren OpenSSL/BoringSSL CRYPTOGAMS sabitleri
  (`expand 32-byte k` ChaCha20, Montgomery, SHA1/256/512, GHASH, AES-NI, AES-GCM);
  ASCII yoğunluğu orta blokta `%99.2` (Chromium/Node mesaj metinleri); `0x2765000`–`0x27A8000`
  aralığı **`.xdata`** (230.809 fonksiyonun unwind kaydı tek sayfada); kuyrukta **`.idata`**
  (DLL adları + `IMAGE_THUNK_DATA` dizileri, `0x8000000000000000|ordinal` biçimli ordinal importlar).
- `.data`: `0xFFFFFFFF80000000` (işaret maskesi), `0x142FA51D0` (→ `.text` işaretçisi),
  `0x00002B992DDFA232` (GS cookie), 61 adet ≥256 baytlık sıfır bloğu.
- Gömülü **8 adet webpack JS paketi**: `browser_init`, `isolated_bundle`, `node_init`,
  `preload_realm_bundle`, `renderer_init`, `sandbox_bundle`, `utility_init`, `worker_init`.
- Protobuf tanımlayıcıları (`chrome.cros.reporting.proto`, `optimization_guide.proto`…), ICU 78,
  Skia, V8, perfetto, tflite, crashpad izleri.

## 5) Bağımlılıklar

- Statik: Chromium + Node.js + ICU + Skia + BoringSSL + libuv + zlib + protobuf + perfetto.
- Dinamik olarak yüklenen DLL adları (metin olarak doğrulandı): `ffmpeg.dll`, `GDI32.dll`,
  `CFGMGR32.dll`, `VERSION.dll`, `WINMM.dll`, `WS2_32.dll`, `KERNEL32.dll`, `ntdll.dll`,
  `CRYPT32.dll`, `DWrite.dll`, `dbghelp.dll`, `dxgi.dll`, `dcomp.dll`, `dxcompiler.dll`, `dxil.dll`,
  `vulkan-1.dll`, `vk_swiftshader.dll`, `libEGL.dll`, `directml.dll`, `webauthn.dll`, `powrprof.dll`,
  `WlanApi.dll`, `iphlpapi.dll` + erişilebilirlik kancaları (`nvdahelperremote.dll`, `jhook.dll`,
  `gwhk64.dll`, `zslhook64.dll`, `dolwinhk.dll`, `outhelper_x64.dll`, `uiautomation.dll`).
- Sürüm parmak izleri: `Chrome/148.0.7778.280`, `Electron/42.11.18`, V8 `14.8.178.38`,
  `electron.exe` / `electron.exe.pdb` / `app.asar`.

## 6) Güvenlik / imza

- `CERTIFICATE` = Authenticode PKCS#7 (içerik tipi `1.3.6.1.4.1.311.2.1.4`), digest SHA-256,
  imza `sha256WithRSAEncryption`, **RFC3161 timestamp mevcut** (`1.3.6.1.4.1.311.3.3.1`).
- Zincir **doğrulandı** (openssl): `GlobalSign Root R3` → `Code Signing Root R45` →
  `GCC R45 EV CodeSigning CA 2020` → yaprak sertifika.
- Yaprak: **O/CN = BRIGHT ZENITH PRIVATE LIMITED**, `serialNumber=202416120Z`, C=SG,
  seri no `2E4ED0A5654C00E20927F94C`, geçerlilik **2026-06-18 → 2027-09-07**.
- **İptal kontrolü:** GlobalSign CRL (lastUpdate 2026-11-07, 1.282 kayıt, imzası geçerli) içinde
  bu seri numarası **yok → iptal edilmemiş**.
- **Timestamp zamanı: 2026-11-06 11:16:18 UTC** (imzalama anı).
- Azaltımlar: `/GS` var, `endbr64` **0** (CET/IBT yok), CFG dispatch deseni **0**
  (`__guard_check_icall_fptr` yok) → CFG/CET kapalı görünüyor.
- Anti-debug: yalnız Chromium'un standart metinleri (`IsDebuggerPresent`, `NtQueryInformationProcess`
  vb. arama dizileri); kasıtlı anti-analiz/obfuscation bulgusu yok.

### Bulgu tablosu

| ID | Bulgu | Sınıf | CWE | CVSS | Durum |
|---|---|---|---|---|---|
| F-01 | Dump eksik: DOS/NT header, import descriptor dizisi ve gerçek `.rsrc` yok → Authenticode özeti doğrulanamaz | Bütünlük | CWE-345 | – | **Kanıtlı** |
| F-02 | Dump'ta `.rsrc` yerine 35 baytlık `PADDINGXX` dolgusu var; **gerçek exe'de** `.rsrc` mevcut ve manifest `asInvoker` / `uiAccess=false` | Bütünlük | – | 0.0 | **Çözüldü → §10.2** |
| F-03 | Erişilebilirlik kancaları (`jhook.dll`, `zslhook64.dll`, `nvdahelperremote.dll`…) isimle yükleniyor; arama yolu denetimi yapılamıyor | DLL arama yolu | CWE-427 | 6.5–7.8 (koşullu) | **Koşullu** |
| F-04 | CFG/CET yok, yalnız `/GS` → bellek bozma saldırılarında sertleştirme zayıf | Sertleştirme | CWE-693 | 3.7 (ortam) | **Kanıtlı** |
| F-05 | Electron 42.11.18 / Chrome 148.0.7778.280 bileşen sürümleri (CVE maruziyeti sürüm takvimine bağlı) | Tedarik zinciri | CWE-1104 | değişken | **İzleme** |
| F-06 | `CPADinfo`, `LZMADEC`, `malloc_h`, `prot`, `_RDATA`, `.rodata`, `.fptable` **gerçek PE section'ları** (Qoder IDE.exe v1.39.1 section tablosunda birebir) — isimler özel linker/packer'dan | – | – | **Çözüldü → §10.2** |
| F-07 | İmzalı ama imza "iyi niyet" garantisi değil; EV sahibi yazılımın kendisi ise beklenen durum | Süreç | – | – | **Kanıtlı** |
| F-08 | Yerleşik cihaz-içi LLM API yüzeyi (`AIPromptAPI`, `AILanguageModel`, `on_device_model.mojom.*`) derlemede mevcut; bayrak/origin-trial açıksa sayfa JS'i yerel model çalıştırabilir | AI API maruziyeti | CWE-693 / CWE-770 | 3.7–5.3 (koşullu) | **Koşullu** |
| F-09 | Üçüncü taraf AI sağlayıcı endpoint'i (OpenAI/Anthropic/Gemini API/DeepSeek/Ollama…) **yok**; uygulamanın kendi AI backend'i bu EXE'de değil, `app.asar`/JS katmanında | Kapsam | – | – | **Kanıtlı** |

## 6.5) AI'ya ait API'ler — kritik API envanteri (derin tarama)

Tarama: 15 dump dosyasının tamamı, hem ASCII hem **UTF-16LE**; 5 anahtar grubu
(sağlayıcı host'ları, wire-protokol yolları, SDK sembolleri, Chromium cihaz-içi AI yığını, vendor adı).
Ham çıktı: `sonuc/raw/s8_ai.txt`.

### A) Üçüncü taraf AI sağlayıcı API'si: **YOK**

`openai`, `anthropic`, `claude`, `gpt-4/gpt-4o`, `generativelanguage.googleapis.com`,
`vertexai/aiplatform`, `deepseek`, `dashscope/qwen`, `moonshot/kimi`, `bigmodel/zhipu`,
`volcengine/ark`, `hunyuan`, `ernie/baidubce`, `xfyun`, `groq`, `mistral`, `openrouter`,
`huggingface`, `ollama/localhost:11434`, `azure openai` → **0 gerçek isabet** (ASCII + UTF-16).

Yanlış pozitifler (bağlamı doğrulandı, AI ile ilgisi yok):
`cohere` 38 → "coherent"; `replicate` 13 → "replicate/replication"; `ernie` 1 → "**V**ernier";
`completions`/`stream: true`/`tokenizer` isabetleri → `.rdata` başındaki BoringSSL
sabit bloğunun rastgele baytları; `cursor` 294 → fare/imleç; `mistral`, `ggml`, `torch` ("torch not supported") → tek tük kelime eşleşmesi.

### B) Derlemede GERÇEKTEN bulunan AI API'leri = **Chromium cihaz-içi (on-device) AI yığını**

Mojo arayüzleri (RVA'lar `.rdata` tabanı 0xB0B8000'e göre):

| Arayüz | Amaç | RVA |
|---|---|---|
| `blink.mojom.AIManager` + `AIManagerCreate{LanguageModel,Summarizer,Writer,Rewriter,Proofreader,Classifier}Client` | Renderer→tarayıcı AI fabrikası (6 alt API) | 0x0C4009FF–0x0C400CB4 |
| `blink.mojom.AILanguageModel`, `AIClassifier`, `AISummarizer`, `AIWriter`, `AIRewriter`, `AIProofreader`, `AIPageContentAgent` | Prompt / sınıflandırma / özetleme / yazma / yeniden yazma / düzeltme / sayfa-içeriği ajanı | 0x0C400ADF, 0x0C413E61+ |
| `on_device_model.mojom.{OnDeviceModelService, OnDeviceModel, Session, StreamingResponder, ContextClient, DownloadObserver}` | Yerel model servisi, oturum, akışlı yanıt, model indirme | 0x0C409218–0x0C409688 |
| `on_device_model.mojom.{TextSafetyModel, TextSafetySession, AsrStreamInput, AsrStreamResponder}` | Prompt metin güvenliği filtresi + yerel ASR (konuşma) akışı | 0x0C4094C0–0x0C409540 |
| `optimization_guide.mojom.{ModelBroker, ModelSolution, ModelSubscriber}` | Model manifest/çözüm dağıtımı | 0x0C642CBE, 0x0C6A4355, 0x0C6B3DD7 |
| `webnn.mojom.{WebNNContextProvider, WebNNContext, WebNNGraph, WebNNGraphBuilder, WebNNTensor, WebNNServiceIntrospection(+Client)}` | WebNN grafik/tensör API'si (donanım hızlandırmalı çıkarım) | 0x0C42xxxx |

JS/uzantı tarafına açılan isimler: `AIPromptAPI`, `AIPromptAPIForExtension`, `AIPromptAPIForWorkers`
(0x0C413E61/6D/85), `BuiltInAIAPIsEnabled` (0x0D2EA430), origin trial `aiLanguageModelOriginTrial`
(0x0CE20078), `kLanguageModel` (0x0C221D90), `AILanguageModelPromptContent` (0x0C2220CB) ve
tam sözlük tipi: `LanguageModel{Temperature,TopK,PromptOptions,Message,MessageRole,MessageContent,
ToolCall,ToolResult,ToolDeclaration,CreateOptions,CloneOptions,AppendOptions,ContextWindow}`.

Model/çıkarım motorları: `OptimizationGuideOnDeviceModel` bileşeni (0x0D301036),
`OnDeviceModelWarmDrivers`, `on_device_model_print_compositor`; **LiteRT/TFLite**
(0x0D352D7E+, `tflite.proto.{NNAPISettings,GPUSettings,HexagonSettings,XNNPackSettings,
CoreMLSettings,EdgeTpuSettings,…}` 0x0CFFB3A8+), **ONNX Runtime** (`model%d.onnx` 0x0D35A06E,
`webnn-ort-*` anahtarları 0x0C4254B0+), **DirectML** (`directml.dll`).
Ölçüm metrikleri: `OptimizationGuide.ModelExecution.{OnDeviceFirstResponseTime,
OnDeviceResponseCompleteTokens,OnDeviceExecuteModelResult,…}` (0x0C6B4228+).

### C) Google servis host'ları (AI değil, ama veri akışı yüzeyi)

`chromereporting-pa`, `chromewebstore`, `safebrowsing`, `passwordsleakcheck-pa`,
`accountcapabilities-pa`, `translate`, `oauth2` + `oauthaccountmanager` (`.mtls` varyantlarıyla),
`people`, `classroom`, `tasks`, `c.bigcache`, `www.googleapis.com`, `www.gstatic.com`, `ssl.gstatic.com`.
Başlık: `x-goog-api-key` (0x0D22B48D).
**Not:** `optimizationguide-pa.googleapis.com` ve `aida.googleapis.com` literal olarak **yok** →
cihaz-içi model servis adresi bu dump'ta yer almıyor.

### D) Yorum

Bu EXE **stok Electron kabuğu**; Qoder'in kendi AI backend'i (sohbet/agent uç noktaları, API anahtarı
işleme, model adları) `resources/app.asar` içindeki JS'te yaşar, burada değil. Dolayısıyla "AI'ya ait
kritik API" olarak bu dump'ta **yalnızca Chromium'un yerel LLM/Prompt API'si** listelenebilir;
sağlayıcı sırrı/anahtarı/endpoint'i içermez.

## 7) Tuhaf dosyalar ne? (asıl merak edilen)

- **`malloc_h`**: Gerçek x64 kod. `call r12`, `lock cmpxchg`, `xor rax,0x4c833e95` →
  **Chromium PartitionAlloc** ayırıcısının bir dilimi (prologu kesilmiş, 356 komut).
- **`LZMADEC`**: 4.593 bayt x64 görünümlü kod ama **1.427 komutun hiçbirinde RIP-göreli operand yok**;
  bu imajın gerçek kodunda oran %4.5. Yani bu blok büyük olasılıkla **veri** ya da başka bir
  modülden kesilmiş parça — "LZMA çözücü" olduğu *doğrulanamadı*.
- **`CPADinfo`** = `"daPC8\0"` + `1` ; **`prot`** = 147 sıfır; **`.fptable`** = 256 sıfır;
  **`.rsrc_1`** = `PADDINGXX` dolgusu → bunlar çalışan bir kod değil, **araç/dolgu kalıntısı**.
- **`_RDATA` / `.rodata`**: `0x02FFxxxx` desenli ve 64/16/8 adımlı sayısal tablolar
  (kodek/DSP tipi arama tabloları). Electron'un standart section'ı değil.
- Sonuç: **9 küçük dosya** (`.fptable`, `.rsrc_1`, `CPADinfo`, `LZMADEC`, `malloc_h`, `prot`,
  `_RDATA`, `.rodata`, `.tls`) gerçek PE bölümü gibi davranmıyor; dump aracının ürettiği
  artık/karışmış bloklar olarak sınıflandırıldı.

## 8) Kimliklendirme ve güven düzeyi

- Elektron tabanlı bir masaüstü uygulamasının kabuğu: **yüksek güven** (PDB adı, sürüm dizeleri,
  Electron şablonları).
- Ürün eşleşmesi: EV sertifikası sahibi **BRIGHT ZENITH PRIVATE LIMITED**, `qoder.com` /
  `docs.qoder.com` altbilgisinde adı geçen şirket → **Qoder masaüstü uygulaması** (orta-yüksek güven,
  harici kaynak: qoder.com sayfa altbilgileri, 2026-11-08).
  İkincil ipucu: klasör adı `qqds`.

## 9) Yöntem / tekrar üretilebilirlik

`sonuc/tools/` içindeki Python betikleri (Python 3.11 + capstone 5.0.7, openssl 3.x):
`s1_ident.py` (string/parmak izi), `s2_structs.py` (layout, `.reloc`/`.pdata`/`.tls` ayrıştırma),
`s3_text.py` (ImageBase, `.text` tarama, capstone), `s4_rdata.py` (.rdata zekâsı, gömülü nesne),
`s5_place.py` (blob yerleşimi, mitigasyonlar), `s6_imports.py` (.idata kalıntısı).
Ham çıktılar: `sonuc/raw/`. Komut: `python sonuc/tools/s2_structs.py` vb.

**Sınırlar:** Header'lar olmadığı için bölüm sırası/sayısı, `.rsrc`, import descriptor dizisi ve
Authenticode özeti **kanıtlanamaz**; RVA tabanları `.text` ve `.data` için kanıtlı, `.rdata` için
±1 sayfa toleranslıdır.  → **§10'da bu sınır kapatıldı** (gerçek exe bulundu, okundu).

---

# 10) DİSK ANALİZİ — kurulumlar, app.asar ve GERÇEK AI UÇ NOKTALARI

> Yöntem: yalnızca **okuma** (Get-AuthenticodeSignature, PE parse, ASAR parse). Kurulum
dizinlerine **hiçbir şey yazılmadı/silinmedi**; çıkarılan kopya `k:\qqds\sonuc\qoder_kaynak` içine yapıldı.

## 10.1 Makinede bulunan ilgili kurulumlar

| Exe | Boyut | Sürüm | İmza sahibi (Get-AuthenticodeSignature) | Durum | SHA-256 |
|---|---|---|---|---|---|
| `F:\Qoder IDE\Qoder IDE.exe` | 235.524.592 | 1.39.1 | **BRIGHT ZENITH PRIVATE LIMITED** (GlobalSign EV, serial 2E4ED0A5…) | **Valid** | `ecdfa4a77d05f89f89aea302738e6e64d3c15f48f5efd0450897635d48de0877` |
| `F:\Qoder\Qoder.exe` | 225.500.656 | 0.4.3 | BRIGHT ZENITH PRIVATE LIMITED | Valid | `6d9ec976ebe7f98e19358435ced91177986f28c98fc49db1d68968ce5e78f3da` |
| `…\Programs\Qoder CN\Qoder CN.exe` | 225.510.400 | 0.5.1 | **Alibaba Cloud Computing Co., Ltd.** (DigiCert) | Valid | `64fdec5a…` |
| `F:\Deepharm\DeepSeek Harness.exe` | 244.481.512 | – | Hangzhou DeepSeek AI Co., Ltd. (GlobalSign EV) | Valid | `df4e91fd…` |
| `…\Programs\Antigravity\resources\app.asar` | 4.526.397 | – | (Google Antigravity, sadece asar) | – | – |

app.asar kopyaları: `F:\Qoder\resources\app.asar` (141.352.046), `Qoder CN\resources\app.asar` (196.831.317),
`F:\Deepharm\resources\app.asar` (121.348.951), Antigravity (4.526.397).
`F:\Qoder IDE` ise **paketlenmemiş** kurulum: `resources\app\` (5.346 dosya / 524.785.049 B).

## 10.2 k:\qqds dump'ının kaynağı KANITLANDI → `F:\Qoder IDE\Qoder IDE.exe`

| Section | Gerçek PE (VA/VSIZE) | Bizim dosya | Sonuç |
|---|---|---|---|
| `.text` | 0x1000 / 0x0B0B6B97 | 185.297.815 B | **birebir** |
| `.rdata` | **0x0B0B8000** / 0x027A72F0 | 41.579.248 B | **birebir** (§2 tahminim doğru) |
| `.data` | **0xD860000** / VSIZE 0x3382CC (raw 0x1C8C00) | 1.870.848 B | **birebir** (GS cookie kanıtı doğrulandı) |
| `.pdata` | 0x0DB99000 / 0x524F58 | 5.394.264 B | birebir |
| `CPADinfo` `LZMADEC` `malloc_h` `prot` `_RDATA` `.rodata` `.fptable` `.tls` | gerçek section'lar | aynı boyutlar | **F-06 çözüldü: isimler uydurma değil** |
| `.rsrc` | 0x0E0C8000 / 0x2E5E0 | dump'ta yok (35 B PADDING) | dumper `.rsrc`'i yazmamış |
| `.reloc` | 0x0E0F7000 | 0x11B374 | birebir |

- Manifest (`.rsrc` → RT_MANIFEST 1033): `requestedExecutionLevel level="asInvoker" uiAccess="false"`,
  Common-Controls 6.0, supportedOS Win7→Win10, `maxversiontested 10.0.18362.0` → **yükseltme (UAC) yok**.
- İmza: **Valid**, timestamp imzalayan `Globalsign R45 TSA for CodeSign 202510`.
- `resources\app\build-manifest.json`: **Qoder 1.39.1**, commit `f0f54cd57e70…`, **electronVersion 42.11.18**,
  `buildTime 2026-11-06T11:08:16Z` → sertifikadaki timestamp (11:16:18Z) ile **aynı gün, 8 dk sonra**.
- `product.json`: `applicationName=qoder`, `dataFolderName=.qoder`, `urlProtocol=qoder`,
  `win32AppUserModelId=AlibabaCloud.Qoder`, built-in ext: `aicoding.aicoding-agent` / `-deeplink` / `-integration`.

> Not: Bu, `k:\qqds`'in **Qoder IDE 1.39.1** gövdesinin (electron.exe kabuğu) section-dump'ı olduğunu
> kesinleştirir. Önceki “stok Electron” yorumu doğruydu: AI kodunun tamamı `resources\app` ve `app.asar` içinde.

## 10.3 app.asar (141 MB) yapısı ve çıkarımı

- ASAR başlığı: **4.658 girdi** (39'u `unpacked`), paketli veri **140.129.786 B**, JSON header 1.222.248 B
- Çıkarıldı: **4.619 dosya** → `k:\qqds\sonuc\qoder_kaynak` (`out\`, `node_modules\`, `package.json`)
- En büyük dosyalar: `out/renderer/assets/index-nRmb_3VI.js` 20,78 MB · `out/main/index.js` **12,23 MB** ·
  `node_modules/aoq-electron-sdk/.../AoqClientSdk.dll` 14,68 MB · `@napi-rs/canvas` skia `.node` 27,29 MB ·
  `@img/sharp` `libvips-42.dll` 19,11 MB

## 10.4 AI uç noktaları — environment tablosu (`out/main/index.js` @0x0355900–0x03562xx)

```
prod : website/auth/collaboration = https://qoder.com
       openApi / market / cloudAutomation = https://openapi.qoder.sh
       inferBaseUrl  = https://api2.qoder.sh      <-- MODEL ÇIKARIMI (inference)
       telemetryBaseUrl = https://api2.qoder.sh
       feedbackBaseUrl  = https://center.qoder.sh
test : auth = https://test.qoder.ai ; openApi = test-openapi.qoder.sh ;
       infer = https://test-api2.qoder.sh ; telemetry = https://test-ops2.qoder.sh
CN   : openapi.qoder.com.cn , gateway.qoder.com.cn/algo/ , api.qoder.com/api/v1/cloud ,
       download.qoder.com.cn
diğer: docs.qoder.com · mobile.qoder.com/mobile/download · qoder.com/agents ·
       download.qoder.com/qoder-app/releases/remote-runtime ·
       bailian.console.aliyun.com · modelstudio.console.aliyun.com ·
       it-software.alibaba-inc.com/open/package/publish (softId 3505003)
RUM  : https://btardsb9ml-default-sea.rum.aliyuncs.com/rum/web/v2?workspace=
       default-cms-1199814959048061-ap-southeast-1   (Alibaba ARMS RUM telemetrisi)
```

## 10.5 Hangi AI'ya istek atılıyor? (kanıtlı)

- **Model protokolleri:** `protocols: ["openai","openai-responses","anthropic"]`,
  obje tipi `type:"openai-compatible"`, `authType = anthropic ? "api-key" : "bearer"`,
  etiketler `"OpenAI Compatible"` / `"Anthropic Compatible"`, `configurationKind:"custom-endpoint"` (15),
  **BYOK** 172 isabet, `supportsLoopbackHttp:!0` (localhost/özel uç nokta), `supportsLocalValidation`.
- **Gerçek trafik hedefi:** Qoder'in kendi ağ geçidi → `inferBaseUrl = https://api2.qoder.sh`;
  bölge/endpoint keşfi `/algo/api/v1/version`, `/algo/api/v2/service/region/endpoints`;
  CN'de `gateway.qoder.com.cn/algo/`.
- **Bulunmayanlar:** `gemini`, `deepseek`, `dashscope`, `chat/completions`, `/v1/messages` → 0.
  `claude` yalnızca **plugin uyumluluğu** (`anthropics/skills`, `.claude-plugin`) referansı.
- **Model adları gömülü değil:** istekler `providerId` + `modelKey` (104) ile dinamik; model listesi
  sunucudan alınır → güncel model kadrosu bu dosyada sabit değil.

## 10.6 Kritik HTTP başlıkları / API yolları / env

- Başlıklar: `X-Qoder-Remote-Api-Version: 2`, `X-Qoder-Remote-Protocol-Version`,
  `X-Qoder-Remote-Device-Identity-Version: 1`, `X-Qoder-MCP-Error-Code`, `X-Qoder-Voice-Protocol`,
  `X-Qoder-Voiceprint-Injection`, `X-Asr-Session-Id`, `X-IDE-Platform: app`, `Cosy-ClientType`,
  `User-Agent: Qoder`, `X-Api-Key` (MCP router), `Authorization: Bearer`.
- Yollar: `/algo/api/v1/version`, `/algo/api/v2/service/region/endpoints`, `/api/v1/remote/qoder/...`,
  `/api/v1/cloud`, `/oauth/callback`, **40+ `/api/v1/collaboration/**`** REST yolu
  (projects, discussions, issues, members, agent-profiles, agent-executions, invocation-policy,
  `files/{fileId}/download-authorizations`).
- **168 adet `QODER_*` env değişkeni**: `QODER_AUTH_BASE_URL`, `QODER_AUTH_CLIENT_ID`,
  `QODER_AUTH_REDIRECT_URI`, `QODER_AUTH_DIRECT_DEVICE_FLOW`, `QODER_CONFIG_DIR`,
  `QODER_CLI_*`, `QODER_E2E*`, `QODER_DESKTOP_UPDATE_TEST`, `QODER_APP_PLUGIN_ALLOW_UNVERIFIED`…
- Feature flag başlığı: `x-qoder-beta: session-agent-patch-2026-07-21`.

## 10.7 Ajan / MCP / eklenti yüzeyi

- `@modelcontextprotocol/client` + `/server`, `createSdkMcpServer`, SSE taşıma, `mcp-router.json`,
  MCP OAuth akışı (`/oauth/callback`), IPC kanalları `mcp:server-authorize|retry|cancel|clear-authorization`.
- Plugin kökleri `[".qoder-plugin", ".claude-plugin"]`; skill kaynakları `www.skills.sh` (18),
  `anthropics/skills` (frontend-design), `alirezarezvani/claude-skills` (ux-researcher-designer) →
  prompt/şablon enjeksiyonu bu içeriklerden geliyor.
- Çok-ajanlı işbirliği API'si (agent-profiles/agent-executions/invocation-policy) = yerel ajanlar
  arası ve sunucu tarafı ajan yürütme.

## 10.8 Yeni bulgular

| ID | Bulgu | Sınıf | CWE | CVSS | Durum |
|---|---|---|---|---|---|
| F-10 | Dump kaynağı kesin: Qoder IDE.exe 1.39.1 (imza Valid, timestamp 2026-11-06) | Köken | – | – | **Kanıtlı** |
| F-11 | BYOK/`custom-endpoint`: kullanıcı API anahtarı + **loopback http** endpoint'ine izin (`supportsLoopbackHttp:true`) → anahtarın düz HTTP ile yerel/uzak uca gitme riski | Kimlik bilgisi | CWE-319 / CWE-522 | 4.2–5.9 | **Koşullu** |
| F-12 | MCP sunucuları + plugin'ler üçüncü taraf araç çalıştırır (`X-Api-Key`, OAuth) → güvenilmeyen MCP sunucusu = komut/araç enjeksiyonu yüzeyi | Enjeksiyon | CWE-77 / CWE-94 | 6.5–7.2 | **Koşullu** |
| F-13 | Telemetri + RUM Alibaba ARMS'e (Çin/SEA bölgesi) gidiyor; `telemetryBaseUrl` prod'da api2.qoder.sh | Veri akışı | CWE-359 | 3.1 | **Kanıtlı** |
| F-14 | Prod bundle içinde **test ortamı URL'leri** (`test.qoder.ai`, `test-openapi/test-api2/test-ops2.qoder.sh`) ve test bayrakları (`QODER_E2E*`, `QODER_DESKTOP_UPDATE_TEST`) | Yapılandırma | CWE-489 | 2.0 | **Kanıtlı** |
| F-15 | `.qoder-plugin` + `.claude-plugin` + `www.skills.sh` içerikleri prompt olarak yükleniyor → tedarik zinciri/prompt enjeksiyonu | Tedarik zinciri | CWE-829 | 5.0 | **Koşullu** |

## 10.9 Tekrar üretilebilirlik

```
python sonuc\tools\s9_asar.py      # ASAR başlık indeksi + anahtar kelime taraması
python sonuc\tools\s10_extract.py  # app.asar -> sonuc\qoder_kaynak (4.619 dosya)
python sonuc\tools\s11_urlscan.py  # URL/host çıkarımı  -> raw\s11_urls.txt
python sonuc\tools\s13_models.py   # model/protokol/başlık sayaçları -> raw\s13_models.txt
```
Ham kanıt: `raw\s9_asar_qoder043.json` (4.658 girdi), `raw\s11_urls.txt`, `raw\s12_env.txt` (env bloğu), `raw\s13_models.txt`.

---

# 11) CANLI OTURUM — `api2.qoder.sh` ile gerçek trafik (2026-11-08)

> Araç: `sonuc\tools\qoder_api.py` (bağımlılık yok, token maskelenir, asla düz yazılmaz).

## 11.1 Ağ / altyapı

```
api2.qoder.sh  ->  CNAME ga-bp1giuo8szw4jzbd1bjf4.aliyunga0019.com
                ->  8.223.13.163  /  47.57.188.188   (Alibaba Cloud Global Accelerator)
reverse proxy  :  Envoy  (x-envoy-upstream-service-time, ga-request-id)
arka uç        :  Spring Boot  ({"timestamp":...,"status":404,"error":"Not Found","path":...})
WAF/izleme     :  acw_tc cookie, x-request-id
```

## 11.2 Kimlik doğrulama GEREKTİRMEYEN, çalışan uçlar (200)

| İstek | Sonuç |
|---|---|
| `GET https://api2.qoder.sh/algo/api/v1/ping` | **200** `pong` |
| `GET https://openapi.qoder.sh/algo/api/v1/ping` | **200** `pong` |
| `GET https://api2.qoder.sh/algo/api/v2/service/region/endpoints` | **200** (aşağıdaki topoloji) |

```json
{"writeUrls":["https://api2.qoder.sh"],"readUrls":["https://api2.qoder.sh"],
 "centerNodes":["https://center.qoder.sh"],
 "dataNodeMap":{"codebase":["https://repo1.qoder.sh","https://repo2.qoder.sh"],
                "remote_agent":["https://qts1.qoder.sh","https://qts2.qoder.sh","https://qts3.qoder.sh"]},
 "inferNodes":["https://api3.qoder.sh","https://api2.qoder.sh","https://api1.qoder.sh"]}
```

> Bu uç **auth istemiyor** ve tüm iç topolojiyi veriyor: 3 inference node (api1/2/3), 2 kod-tabanı
> deposu (repo1/2), 3 uzak-ajan node'u (qts1/2/3), merkez (center). Ciddi bir bilgi sızıntısı yüzeyi.

## 11.3 Auth şeması (kanıtlı hata zarfları)

| İstek | Durum | Gövde |
|---|---|---|
| `GET /api/v1/userinfo` (token yok) | 401 | `{"code":"TOKEN_INVALID","message":"missing authorization token"}` |
| `GET /api/v1/userinfo` (geçersiz bearer) | 401 | `{"code":"TOKEN_INVALID","message":"invalid token"}` |
| `POST /api/v1/deviceToken/refresh` | 400 | `{"errorCode":"DeviceRefreshTokenRequired","errorMessage":"refresh_token is required"}` |
| `POST /api/v1/jobToken/exchange` | 400 | `{"errorCode":"BadRequest"}` |
| `POST /algo/api/v2/service/realtime-voice/aoq/sessions` | **403** | (uç mevcut, yetki istiyor) |
| `GET  /algo/api/v2/service/ws/asr` | **400** | (uç mevcut — WebSocket ASR yükseltmesi bekliyor) |
| `GET  /algo/api/v2/user/plan` | **403** | (uç mevcut) |
| `POST /algo/api/v1/chat\|completions\|messages\|infer...` | 404 | düz REST chat yolu **yok** |

## 11.4 Model trafiği nereden akıyor?

- Düz `chat/completions` yolu **yok** (hepsi 404). Kod kanıtı: istekler
  `https://openapi.qoder.sh` + **`/api/v1/remote${path}`** üzerinden, `Accept: text/event-stream` (SSE)
  ve `Authorization: Bearer <token>` + `X-Qoder-Remote-Api-Version: 2` ile gidiyor.
- Ses: `/api/v2/service/ws/asr` (WS) ve `/api/v2/service/realtime-voice/aoq/sessions`.
- Kod tabanı indeksleme: `repo1/repo2.qoder.sh`; uzak ajan: `qts1..3.qoder.sh`.

## 11.5 Token durumu (önemli)

- `~/.qoder/state.json` → `{"lastLoginMethod":"job_token"}`; akış
  `/api/v1/jobToken/exchange` → `/api/v1/me/jobToken` → `/api/v1/jobToken/refresh`.
- `~/.qoder/.auth` sadece `machine_id` içeriyor; asıl bearer
  `%APPDATA%\Qoder\User\globalStorage\state.vscdb` içinde **`secret://aicoding.auth.*`**
  anahtarlarında ve **DPAPI/safeStorage ile şifreli** (düz JWT taraması: 0 sonuç).
- Bu yüzden canlı model çağrısı için token'ın **kullanıcı tarafından verilmesi** gerekiyor.
  İstemci 3 yolu destekler: `--token`, `%QODER_TOKEN%`, `sonuc\qoder_token.txt` (çıktıda maskelenir).

## 11.6 Kullanım (token verildiğinde)

```powershell
cd k:\qqds
python sonuc\tools\qoder_api.py ping          # 200 pong  (token gerekmez)
python sonuc\tools\qoder_api.py regions       # topoloji  (token gerekmez)
python sonuc\tools\qoder_api.py probe         # 401/403/404 matrisi
$env:QODER_TOKEN="<BURAYA_TOKEN>"
python sonuc\tools\qoder_api.py me            # /api/v1/userinfo
python sonuc\tools\qoder_api.py plan          # /api/v2/user/plan
python sonuc\tools\qoder_api.py usage         # /api/v2/quota/usage + /sash/api/v2/me/usage
python sonuc\tools\qoder_api.py mcp           # /apphub/api/v1/me/mcp-servers
python sonuc\tools\qoder_api.py raw GET /api/v1/remote/environments --host openapi
```

## 11.7 Yeni bulgular

| ID | Bulgu | Sınıf | CWE | CVSS | Durum |
|---|---|---|---|---|---|
| F-16 | `/algo/api/v2/service/region/endpoints` **kimlik doğrulamasız** iç topolojiyi (infer/repo/qts node listesi) döndürüyor | Bilgi ifşası | CWE-306 / CWE-200 | 5.3 | **Kanıtlı (canlı)** |
| F-17 | Uçlar `401 TOKEN_INVALID` / `403` ile ayrışıyor; hata gövdeleri sunucu/rota varlığını doğruluyor (enumeration kolaylığı) | Bilgi ifşası | CWE-203 | 3.7 | **Kanıtlı** |
| F-18 | Bearer token IDE'de DPAPI ile şifreli saklanıyor (iyi); ancak `machineToken` `umid-cache.json` içinde **düz metin** | Kimlik bilgisi | CWE-312 | 4.0 | **Kanıtlı** |

> Not: Bu oturumda hiçbir kimlik bilgisi toplanmadı/çözülmedi; yalnızca auth'suz uçlar ve hata zarfları okundu.

---

# 12) TOPOLOJİ + “hangi AI'lar?” — derin API avı (canlı + kod)

## 12.1 Servis topolojisi (canlı `region/endpoints` + kod)

```
                        ┌──────────────────────────────────────────────┐
   qoder.com (auth/web) │  OAuth device-flow (PKCE S256, nonce, machine_id)
                        │  /device/selectAccounts , /api/v1/deviceToken/poll
                        └───────────────┬──────────────────────────────┘
                                        │ bearer + job_token
   openapi.qoder.sh  ◄──────────────────┴─────────►  api1/2/3.qoder.sh  (INFER)
   (openApiBaseUrl, /api/v1/remote*, SSE)            (model listesi + çıkarım)
        │                                                   │
        │                                                   ├─ repo1.qoder.sh / repo2.qoder.sh   (codebase index)
        ├── center.qoder.sh  (telemetry/feedback/center)     └─ qts1/2/3.qoder.sh               (remote agent)
        │
        ├── apphub/api/v1  (MCP servers, sites)
        └── sash/api/v1-2  (usage, credits, organizations)
```

- `api2.qoder.sh` → CNAME `ga-bp1giuo8szw4jzbd1bjf4.aliyunga0019.com` → **8.223.13.163 / 47.57.188.188**
  (Alibaba Cloud Global Accelerator) → Envoy → Spring Boot. `openapi.qoder.sh` → GA `cn-hongkong` (`GA-AP` header).
- CN kurulumu (Qoder CN) ayrı: `gateway.qoder.com.cn/algo/`, `openapi.qoder.com.cn`, `api.qoder.com/api/v1/cloud`.

## 12.2 Bulunan API uçları (kod + canlı doğrulama)

| Uç | Yöntem | Durum | Not |
|---|---|---|---|
| `/algo/api/v1/ping` | GET | **200** | auth'suz, `pong` |
| `/algo/api/v2/service/region/endpoints` | GET | **200** | auth'suz — tüm node listesi |
| `/algo/api/v3/service/region/endpoints`, `/algo/api/v5/service/region/endpoints` | GET | kod | daha yeni sürümler |
| **`/algo/api/v2/model/list?Encode=1`** | GET | **403 `{"code":"101","message":"Signature invalid"}`** | **MODEL KATALOĞU** — imza gerekiyor |
| `/algo/api/v2/model/list?Encode=1&outerProviders=…` | GET | kod | BYOK/dış sağlayıcı filtresi |
| `/algo/api/v2/service/ws/asr` | WS/GET | 400 (var) | gerçek zamanlı ses→metin |
| `/algo/api/v2/service/realtime-voice/aoq/sessions` | POST | 403 (var) | gerçek zamanlı ses oturumu (AOQ SDK) |
| `/algo/api/v2/user/plan` | GET | 403 (var) | plan/kota |
| `/api/v1/userinfo`, `/api/v2/user/plan`, `/api/v2/quota/usage`, `/api/v1/me/data-policy` | GET | 401 | openapi; `TOKEN_INVALID` |
| `/api/v1/deviceToken/poll?nonce&verifier&challenge_method` | GET | kod | device-flow tamamlama |
| `/api/v1/deviceToken/refresh` | POST | 400 `DeviceRefreshTokenRequired` | refresh_token |
| `/api/v1/jobToken/exchange`, `/api/v1/jobToken/refresh`, `/api/v1/me/jobToken` | POST/GET | 400/kod | `lastLoginMethod: job_token` |
| `/api/v1/remote${path}` (SSE) | GET/POST | kod | **model akışı buradan** (`Accept: text/event-stream`) |
| `/api/v1/tracking` | POST | kod | `withSignature("sign")` |
| `/api/v1/collaboration/**` (40+) | REST | kod | takım/ajan işbirliği |
| `/apphub/api/v1/me/mcp-servers`, `/sash/api/v1-2/**` | GET | 401 | MCP + kullanım/kota |

## 12.3 İstek imzalama (neden 403?)

SDK (`@qoder-ai/qoder-agent-sdk/dist/_worker/qoder-worker-runtime.obf.mjs`, 33 MB obfuscated):

```js
class AuthManager { constructor(secretKey){this.secretKey=secretKey}
  generateSignature(payload){                       // HMAC-SHA256
    const key = Buffer.from(this.secretKey,'hex');
    return crypto.createHmac('sha256', key).update(payload,'utf8').digest('hex');
  } }
```

- `withSignature("auth")` → bearer/oturum anahtarıyla imza; `withSignature("sign")` → ayrı “sign” anahtarıyla.
- İmza anahtarı **sunucudan oturum içinde** geliyor (binary'de gömülü değil) → token olmadan imza üretilemez,
  bu yüzden `model/list` 403 dönüyor. Anahtar hex kodlanmış 32-byte HMAC anahtarı.

## 12.4 Model kataloğu nerede?

- Sunucu: `GET {infer}/algo/api/v2/model/list?Encode=1` (imzalı+token).
- Yerel önbellek: `~/.qoder/.models/<uid>/catalog-v7` (90.220 B) ve `catalog-v6` (93.508 B) —
  içerik **şifreli**: base64 → sihirli başlık `QMC\x01` (0x51 0x4D 0x43 0x01), gövde AES.
- `~/.qoder/.models/default` → `{"key":"auto","uid":"…"}` → varsayılan model **“auto”** (yönlendirme sunucuda).
- Dış sağlayıcı (BYOK) kataloğu: `~/.qoder/.models/<uid>/external-providers/catalog-v1-<sha256[0:24]>`.

## 12.5 “Hangi AI'lar ile konuşabiliyoruz?” — şu anki kanıt durumu

| Katman | Kanıt |
|---|---|
| Protokol | `openai`, `openai-responses`, `anthropic` (BYOK/custom-endpoint) — kod |
| Varsayılan | `key: "auto"` → Qoder'in kendi router'ı (`inferNodes` api1/2/3) — kod + cache |
| Model adları | **yalnızca sunucu kataloğunda**; yerel kopya şifreli → token'sız listelenemiyor |
| Sağlayıcı izleri | `anthropics/skills`, `.claude-plugin` (uyumluluk), Alibaba Bailian/ModelStudio konsol linkleri |
| Ses | `/api/v2/service/ws/asr` + `realtime-voice/aoq/sessions` (yerel/uzak ASR) |

> Yani teknik olarak “hangi modeller” sorusunun cevabı **`/api/v2/model/list`** çıktısında.
> Token + imza anahtarı verildiği anda `qoder_api.py` bu listeyi çekip rapora ekleyecek.

## 12.6 Yeni bulgular

| ID | Bulgu | Sınıf | CWE | CVSS | Durum |
|---|---|---|---|---|---|
| F-19 | Model kataloğu ucu (`/api/v2/model/list`) yalnızca **imza** ile korunuyor; imza = HMAC-SHA256(oturum anahtarı, kanonik istek) | Kimlik doğrulama | CWE-306 | 5.0 | **Kanıtlı** |
| F-20 | Katalog önbelleği `~/.qoder/.models/*/catalog-v*` şifreli ama **sihirli başlık + sabit yapı** (QMC\x01) → sürüm/format parmak izi | Kriptografi | CWE-311 | 2.5 | **Kanıtlı** |
| F-21 | Varsayılan model `auto`; model seçimi sunucu tarafında → istemci tarafında model sabitleme yok (tedarik/test edilebilirlik riski) | Yapılandırma | CWE-1059 | 2.0 | **Kanıtlı** |

---

# 13) CANLI ERİŞİM SAĞLANDI — gerçek model kataloğu (2026-11-08)

## 13.1 Token nasıl elde edildi (kullanıcı izniyle, değer yazılmadı)

1. `%APPDATA%\Qoder\Local State` → `os_crypt.encrypted_key` (başında `DPAPI` işareti)
2. `CryptUnprotectData` (CurrentUser) → **32 byte AES anahtarı**
3. `state.vscdb` → `secret://aicoding.auth.userInfo` = `{type:'Buffer'}` → `v10` + nonce(12) + AES-256-GCM
4. Şifre çözüldü → `{id, token:"dt-…"(27), refreshToken:"drt-…"(28), expireTime, name, email, userType:"personal_standard", featureSwitches.allow_byok:0, …}`
5. Bu token **doğrudan çalıştı** (aşağıdaki çağrılar 200).

> Token dosyada `sonuc\qoder_token.txt` (maskelenir, rapora yazılmadı). İş bitince silinmeli.

## 13.2 Kimlik doğrulamalı canlı yanıtlar (hepsi 200)

| Çağrı | Sonuç (özet) |
|---|---|
| `GET openapi/api/v1/userinfo` | `id=e916dc5a-…`, `source=sso.google`, `created_at=2025-12-03`, PII **redakte** |
| `GET openapi/api/v2/user/plan` | `user_type=personal_standard`, `plan_tier_name=**Free**`, `wiki=false, quest=true, code_review=false` |
| `GET openapi/api/v2/quota/usage` | `addOnQuota: total=900, used=455, remaining=445 (%0.51)` |
| `GET openapi/sash/api/v2/me/usage` | aynı kota, `displayMode=qoder` |
| `GET openapi/apphub/api/v1/me/mcp-servers` | `{"servers":[]}` |
| `GET openapi/api/v1/remote/environments` | **200 — model kataloğu (aşağıda)** |
| `GET openapi/api/v1/remote/sessions` | **200** — 7 bulut oturumu (`session_context.model`, `permission_mode`) |
| `GET api2/algo/api/v2/model/list?Encode=1` | 403 `Signature invalid` (imza şart) |

## 13.3 **Hangi AI'lar? — canlı katalog (12 model, env `Default`)**

| modelId | Görünen ad | Fiyat | Varsayılan | Yeni | Yetenek |
|---|---|---|---|---|---|
| `auto` | **Auto** | 0.5x | ✅ | – | Vision |
| `ultimate` | **Ultimate** | 0.4x | – | – | Reasoning + Vision |
| `efficient` | **Efficient** | 0.3x | – | – | Vision |
| `qmodel_38max` | **Qwen3.8-Max** | 0.2x | – | ✅ | Reasoning + Vision |
| `qfmodel` | **Qwen3.8-Flash** | 0.04x | – | ✅ | Reasoning + Vision |
| `kmodel_latest` | **Kimi-K3.1-Pro** | 1.0x | – | ✅ | Vision |
| `kmodel` | **Kimi-K2.8-Preview** | 0.8x | – | ✅ | Vision |
| `gmodel` | **GLM-5.3** | 0.8x | – | ✅ | Reasoning + Vision |
| `gfmodel` | **GLM-5.3-Flash** | 0.1x | – | ✅ | Reasoning + Vision |
| `dmodel` | **DeepSeek-V4-Pro** | 0.5x | – | ✅ | Reasoning + Vision |
| `dfmodel` | **DeepSeek-Flash** | 0.1x | – | ✅ | Reasoning + Vision |
| `mmodel` | **MiniMax-M3.1-Flash** | 0.1x | – | ✅ | Reasoning + Vision |

Sağlayıcı dağılımı: **Alibaba Qwen (2)**, **Moonshot Kimi (2)**, **Zhipu GLM (2)**, **DeepSeek (2)**,
**MiniMax (1)** + **3 adlandırılmış yönlendirici** (`auto/ultimate/efficient`). `source=system` ⇒ hepsi Qoder
hesabı üzerinden faturalanıyor; BYOK (`allow_byok=0`) bu hesapta kapalı.

## 13.4 Oturumlar (remote agent)

`/api/v1/remote/sessions` → 7 kayıt; örnek alanlar: `session_id=qs_…`, `session_status=idle`,
`execution_type=cloud`, `session_context={model: qfmodel|qmodel_38max, work_mode: general,
permission_mode: auto}`, `origin=android`, `environment_id=env_…`.

## 13.5 Yeni bulgular

| ID | Bulgu | Sınıf | CWE | CVSS | Durum |
|---|---|---|---|---|---|
| F-22 | `dt-…` bearer token **27 karakter**, uzun ömürlü ve cihaz/process bağımlılığı yok → aynı kullanıcı oturumunda herhangi bir process yeniden kullanabilir (replay) | Kimlik doğrulama | CWE-522 / CWE-294 | 5.5 | **Kanıtlı (canlı)** |
| F-23 | `/api/v1/remote/environments` token sahibine **model kataloğu + fiyat çarpanları + kota** veriyor; `/remote/sessions` oturum başlıklarını/origin'i sızdırıyor | Bilgi ifşası | CWE-200 | 4.3 | **Kanıtlı (canlı)** |
| F-24 | Model kataloğu iki ayrı yerden alınabiliyor (imzasız `remote/environments` vs imzalı `model/list`) → imza kontrolü **tutarsız uygulanmış** | Yetkilendirme | CWE-863 | 5.0 | **Kanıtlı** |
| F-25 | Token `v10` + DPAPI ile korunuyor (iyi) ancak makine kullanıcısına bağlı; aynı kullanıcıda çalışan zararlı yazılım tek adımda çözebilir | Kimlik bilgisi | CWE-522 | 4.4 | **Kanıtlı** |

## 13.6 Tekrar üretilebilirlik

```
python sonuc\tools\s21_decrypt_store.py   # DPAPI + AES-256-GCM -> token (maskeli)
python sonuc\tools\qoder_api.py me|plan|usage|mcp   # kimlik doğrulamalı çağrılar
python sonuc\tools\s23_live_models.py     # canlı model kataloğu -> raw\s23_live_models.json/.txt
```

> **GİZLİLİK:** Bu bölümdeki token ve PII değerleri rapora yazılmadı; yalnızca `raw/` altındaki yerel
> dosyalarda bulunur. Token dosyası (`sonuc\qoder_token.txt`) iş bitince silinmelidir.

---

```
################################################################################
#                                                                              #
#   ★ ★ ★   Ö Z E L   A L A N  —  K R E D İ / K O T A   B Ü T Ü N L Ü Ğ Ü   ★ ★ ★
#                                                                              #
#   Konu : kredi limiti ile oynama (credit / quota manipulation)               #
#   Tarih: 2026-11-08   Yöntem: statik + canlı ama YIKICI OLMAYAN testler        #
#   Sonuç: KANITLANMIŞ AÇIK YOK  (billing sunucu tarafında)                      #
#                                                                              #
################################################################################
```

# 14) ★ KREDİ LİMİTİ İLE OYNAMA — özel inceleme

## 14.0 Yönetici özeti (tek paragraf)

`priceFactor`, `totalUsagePercentage`, `addOnQuota`, `isQuotaExceeded` gibi **tüm kredi alanları sunucudan
salt-okunur** geliyor; istemci hiçbir yerde *kredi miktarı/harcama* göndermiyor (`reportUsage`, `consumeCredit`,
`deduct`, `chargeUser` → **0 isabet**, 33 MB SDK'da). Kimlik yalnızca `Authorization: Bearer dt-…` ile belirleniyor;
`?userId=`, `?plan=`, `?tier=` gibi parametreler ve `X-User-Id` / `X-Qoder-User-Id` başlıkları **tamamen yok sayılıyor**.
Dolayısıyla **“kredi limitini değiştirme/atlatma” biçiminde KANITLANMIŞ bir açık bulunmadı**.
Aşağıda test edilenler (negatif sonuçlar dahil) ve **koşullu/doğrulanması yetki gerektiren** 3 artık risk var.

## 14.1 Trust boundary tablosu (kanıtlı)

| Katman | Kim belirliyor? | Kanıt | Sonuç |
|---|---|---|---|
| Kredi bakiyesi / kullanım | **Sunucu** | `GET /api/v2/quota/usage` → `addOnQuota.total=900, used=455` | İstemci sadece gösterir |
| `priceFactor` (0.04x–1.0x) | **Sunucu** | `remote/environments.metadata.available_models[].priceFactor` | İstemci sadece etiketler |
| Plan / tier | **Sunucu** | `?plan=highest&tier=ultimate` → yine `plan_tier_name: Free` | Parametre injection etkisiz |
| Kimlik | **Token** | `?userId=<fake>` → yine kendi `userId` dönüyor | IDOR/param spoof yok |
| Header spoof | – | `X-User-Id`, `X-Qoder-User-Id` → yok sayıldı | Etkisiz |
| Harcama yazma | **Yok** | `reportUsage/consumeCredit/deduct/chargeUser` = 0 | İstemci fatura edemez |
| Kota kapısı | Sunucu + istemci fallback | `isQuotaExceeded = server ?? (totalUsagePercentage>=100)` | Sadece **UI** kapısı |
| HTTP metotları | Sunucu | `OPTIONS` → 404 (Allow yok) | Yazma yüzeyi görünmüyor |

## 14.2 Canlı testler ve sonuçları (yıkıcı olmayan)

```
GET /api/v2/quota/usage                          -> 200  addOnQuota 900/455 (baz)
GET /api/v2/quota/usage?userId=<fake-uuid>       -> 200  AYNI değerler      (param yok sayıldı)
GET /api/v2/user/plan?plan=highest&tier=ultimate -> 200  plan_tier_name=Free (param yok sayıldı)
GET /api/v2/quota/usage  + X-User-Id/X-Qoder-User-Id -> 200 AYNI değerler   (header yok sayıldı)
OPTIONS /api/v2/quota/usage|user/plan|credits-summary|campaigns -> 404 (Allow başlığı yok)
POST /algo/api/v1/chat/completions (api2)        -> 404  (düz REST çıkarım yolu yok)
GET  /algo/api/v2/model/list?Encode=1 (api2)     -> 403  Signature invalid  (imza = sunucu tarafı)
```

> Not: Bu testlerde **hiçbir yazma/silme/harcama işlemi yapılmadı**; yalnızca GET/OPTIONS ve parametre/başlık
> varyasyonları denendi. POST ile oturum/kredi oluşturma **bilinçli olarak denenmedi** (faturalanabilir işlem).

## 14.3 Koşullu artık riskler (doğrulanmadı — yetkili test gerekir)

| ID | Senaryo | Neden şüpheli | CWE | CVSS (tahmini) | Durum |
|---|---|---|---|---|---|
| **C-01** | `/api/v1/remote/sessions` (POST) ile oturum açıp **kota düşmeden** ajan çalıştırma | Oturum oluşturma imza istemiyor (bearer yeter); kotanın bu uçta da zorlanıp zorlanmadığı bilinmiyor | CWE-863 / CWE-770 | 5.5–7.5 | **DOĞRULANMADI** |
| **C-02** | `goal` şemasındaki `credits_budget` / `credits_used` alanlarının istemci tarafından gönderilmesi | Şemada bu alanlar var (`credits_budget` optional, `credits_used` optional); sunucu bunları *client-reported* kabul ediyorsa hedef (goal) bütçesi manipüle edilebilir | CWE-602 | 4.0–6.0 | **DOĞRULANMADI** |
| **C-03** | `/api/v1/remote/environments` **imzasız** olduğu için `priceFactor`/`available_models` yanıtının MITM/yerel proxy ile değiştirilmesi | Görsel fiyat yanıltma + kullanıcıyı pahalı modele yönlendirme; **faturalamayı değiştirmez** | CWE-345 | 3.0 | **Teorik** |

Ek gözlem (açık değil, yapılandırma): `addOnQuota.expiresAt = 253402214400000` → **31.12.9999** (süresiz ek kredi);
`userQuota.total = 0` iken `addOnQuota.total = 900`. Bu, kredinin “plan” değil “ek paket” olarak tanımlandığını gösterir.

## 14.4 Doğrulama planı (yetki verilirse, ASLA prod hesapta değil)

1. **Test kiracısı** aç (ayrı hesap, sıfır kredi).
2. `POST /api/v1/remote/environments/{id}/sessions` ile tek turluk oturum başlat; önce/sonra `GET /api/v2/quota/usage`.
3. Fark `0` ise → **C-01 doğrulanır** (kota zorlanmıyor) → raporda “High”.
4. Fark >0 ise → C-01 kapanır, kanıt olarak delta loglanır.
5. C-02 için goal oluştur, `credits_budget` alanını `null`/`0` gönderip sunucunun kendi hesabını mı kullandığını gözle.
6. Tüm adımlar tek seferlik, loglanmış, rate-limit’e uygun; **üçüncü kişiye ait hesapla asla**.

## 14.5 Öneriler (savunma tarafı)

- `isQuotaExceeded` **fallback’i kaldırılsın**; karar yalnızca sunucu alanına bırakılsın (fail-closed).
- `remote/environments` ve `remote/sessions` uçları da `model/list` gibi **imza doğrulamasına** tabi tutulsun (F-24).
- `goal.credits_budget/credits_used` istemciden kabul edilmesin; sunucu tarafı hesaplansın.
- Oturum açılışında **atomik kota rezervasyonu** (reserve → commit/rollback) uygulansın.
- Kredi/plan uçlarında `Allow` başlığı ve `405` ile metot sınırlaması netleştirilsin; `OPTIONS` 404 dönmesin.

> **Hukuki/etik not:** C-01/C-02 testleri faturalanabilir işlem doğurur; Qoder tarafından yazılı yetki (bug bounty
> kapsamı) olmadan **çalıştırılmamalıdır**. Bu raporda yalnızca statik kanıt + yıkıcı olmayan okuma testleri vardır.

---

## 14.6 C-01 CANLI TEST — sonuç (kullanıcı onayıyla, tek sefer, temizlendi)

**Zaman damgası:** 2026-11-07T23:51:27Z · **Hesap:** kullanıcının kendi hesabı (yetki verildi)

### Yapılan adımlar ve kanıtlar

| # | İstek | Yanıt | Yorum |
|---|---|---|---|
| 1 | `POST /api/v1/remote/sessions` — **token yok**, `{}` | **401** | Kimlik şart |
| 2 | `POST …/sessions` — token, `{}` | **400 `MissingSessionTarget`** (“employee_id or environment_id is required”) | Uca bearer ile **ulaşıldı**, HMAC imza **istenmedi** |
| 3 | `POST …/sessions` — token, sahte `origin` | **400 `InvalidOrigin`** (“origin is not enabled”) | Enum doğrulaması var (iyi) |
| 4 | `POST …/sessions` — token, gerçek `environment_id` | **201 Created** — `qs_01m6w6s6wd7szmrntt5dtvphhs`, `session_status=init`, `execution_type=cloud`, `employee_type=waker`, `origin=unknown` | **İmzasız oturum açılıyor** |
| 5 | `GET /api/v2/quota/usage` (öncesi/sonrası) | `used 457.0 → 458.0` | ±1 kredi; **oturum açmanın kendisi kredi düşürmedi** (fark aynı penceredeki normal IDE kullanımıyla karışık) |
| 6 | `GET /api/v1/remote/environments` | `session_count: 7 → 8` | Oturum gerçekten oluştu |
| 7 | `DELETE /api/v1/remote/sessions/{id}` | **204 No Content** | Temizlik başarılı |
| 8 | `GET …/sessions?limit=100` + env | `c01-probe` **yok**, `session_count: 7` | Kalıntı bırakılmadı |

### Sonuç

- **F-26 — KANITLANDI (canlı):** `POST/DELETE /api/v1/remote/sessions` **yalnızca bearer** ile çalışıyor;
  `model/list` ise HMAC imza istiyor. Aynı ürün içinde **iki farklı yetkilendirme seviyesi** var
  (CWE-863, CVSS 4.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L`). Etki: token'ı ele geçiren herhangi bir süreç,
  HMAC anahtarı olmadan **bulut ajan oturumu açıp silebilir** (kaynak tüketimi / oturum enflasyonu / iz karıştırma).
- **C-01 (kota atlatma) — KANITLANMADI:** Oturum açılışı tek başına kredi düşürmüyor; gerçek tüketim
  **tur (turn) yürütüldüğünde** sunucuda oluşuyor. Turu tetiklemek worker protokolü (WS/SSE, `worker_jwt`)
  gerektirdiği ve faturalanabilir olduğu için **bu test yapılmadı**. Dolayısıyla “kota düşmeden ajan çalıştırma”
  iddiası **kanıtsız** kalıyor; sunucu tarafı reserve→commit mekanizması varsayılmalı, test kiracısıyla doğrulanmalı.
- **Yeni gözlem (F-27):** Oturum hedefi `environment_id` **veya `employee_id`** olabiliyor — “employee” (ajan personası)
  hedefleme parametresi dışarıya açık; yetki matrisi ayrıca incelenmeli (bilgi seviyesi, CVSS 2.0).

> Toplam maliyet: **0 ölçülebilir kredi** (oturum yalnızca `init` durumunda oluşturulup silindi, tur çalıştırılmadı).

---

## 14.7 F-27 DERİNLEŞTİRME — `employee_id` hedefleme / IDOR testi

**Amaç:** oturum hedefi olarak `environment_id` yerine `employee_id` verilebiliyor; başka kullanıcının
ajanını (employee) hedeflemek mümkün mü?

### Statik bulgu

- `employee_id` / `employees` dizgileri **hiçbir istemci derlemesinde yok**:
  `@qoder-ai/qoder-agent-sdk` (33 MB, 0 isabet), `Qoder IDE 1.39.1 resources` (0 isabet), **Qoder CN** (0 isabet).
- Yani `employee` **sunucu tarafı bir kavram** (muhtemelen web/agents ürünü); masaüstü istemcisi bu alanı hiç göndermiyor.
  Tek ipucu, `POST /remote/sessions` hatası: *“employee_id or environment_id is required”*.

### Canlı testler (hepsi geri alınabilir / veri oluşturmaz)

| # | İstek | Yanıt | Yorum |
|---|---|---|---|
| 1 | `POST /remote/sessions {employee_id: <rastgele uuid4>}` | **404 `NotFound`** — “generated: employee not found” | Var olmayan ID reddedildi |
| 2 | `POST /remote/sessions {employee_id: "emp_test"}` | **404 `NotFound`** — **aynı** mesaj | Format doğrulaması yok ama **hata oracle’ı da yok** |
| 3 | `GET /api/v1/remote/employees` | **200**, `Content-Length: 0` | Boş/stub; veri sızmıyor |
| 4 | `GET /remote/employees?limit=50&offset=0` / `?type=cloud…` | **200**, boş | Parametreler etkisiz |
| 5 | `POST /remote/employees {}` | **200**, boş | Stub — *sessiz başarı* (405/400 olmalıydı) |
| 6 | `GET /remote/employees/<fake>` | **404** (genel `NotFound`) | Uniform hata |
| 7 | `GET /remote/employees` (token yok) | 401 (dolaylı) | Kimlik şart |
| 8 | Oturum listesi son kontrol | `c01-probe` / `e-probe` **yok** | Kalıntı yok |

### Sonuç

- **IDOR KANITLANMADI.** Var olmayan `employee_id` için dönen yanıt **tek tip 404**; “bulundu ama yetkin yok”
  ile “yok” ayrımı yapılmıyor → enumeration oracle’ı yok (CWE-639 riski düşük).
- Başka bir kullanıcının geçerli `employee_id`’siyle test **yapılmadı ve yapılmamalı** (yetki sınırı).
  Bu nedenle “başka kullanıcının ajanını hedefleme” **koşullu/açık uçlu** kalıyor: sunucu tarafı sahiplik
  kontrolü (owner_id == token.sub) **ayrıca doğrulanmalı**.
- `remote/employees` uçları **stub** görünümünde (200 + boş gövde, POST dahil) → bilgi sızıntısı **gözlenmedi**;
  ancak “200 dönüp hiçbir şey yapmama” API hijyen sorunu (F-28, Info).
- Ayakta kalan asıl bulgu: **F-26** (oturum açma/silme imza istemiyor).

| ID | Bulgu | CWE | CVSS | Durum |
|---|---|---|---|---|
| F-27 | `employee_id` oturum hedefleme parametresi istemcide yok, sunucuda var; hata tek tip 404 → oracle yok | CWE-639 | 2.0 (düşürüldü) | **Test edildi — IDOR kanıtlanmadı** |
| F-28 | `POST/GET /api/v1/remote/employees` stub: anlamsız isteklerde **200 + boş gövde** (405/400 yerine) | CWE-754 | 1.5 | **Kanıtlı** |

---

# 15) IP DOSYASI — `8.223.13.163` / `47.57.188.188` (aşırı detay)

## 15.1 Kimlik / sahiplik

| Alan | 8.223.13.163 | 47.57.188.188 |
|---|---|---|
| DNS kaynağı | `api2.qoder.sh` CNAME `ga-bp1giuo8szw4jzbd1bjf4.aliyunga0019.com` | aynı CNAME (ikinci A kaydı) |
| ASN / Org | **AS45102 — Alibaba (US) Technology Co., Ltd.** | **AS45102** (aynı) |
| Coğrafi | Hong Kong, HK (22.2783, 114.1747) — *ipinfo.io, 2026-11-08* | Hong Kong, HK (aynı konum) |
| reverse DNS (PTR) | **yok** | **yok** |
| Erişim modeli | Alibaba Cloud **Global Accelerator (GA)** → Envoy → uygulama | aynı |
| Rol | `inferNodes` üyesi (model çıkarımı + katalog) | aynı (havuzun 2. üyesi) |

**Kanıt:** `Resolve-DnsName` (A/CNAME kayıtları), ipinfo.io JSON (harici kaynak), canlı TLS + HTTP testleri.

## 15.2 TLS parmak izi (SNI'lı ve SNI'sız)

| Test | 8.223.13.163 | 47.57.188.188 |
|---|---|---|
| SNI=`api2.qoder.sh` | TLS **1.2** (negotiated) | TLS **1.2** |
| Sertifika CN | `*.qoder.sh` | `*.qoder.sh` |
| SAN | `*.qoder.sh`, `qoder.sh` | aynı |
| Issuer | `GeoTrust TLS RSA CA G1` (DigiCert Inc, US) | aynı |
| Geçerlilik | 2026-09-09 → **2027-03-27** | aynı |
| **SNI yok** | **aynı sertifika** (varsayılan) | **aynı sertifika** |

Yorum: IP'ler **qoder.sh wildcard'ına adanmış**; SNI'sız bağlantıda başka bir müşteri sertifikası dönmüyor → paylaşımlı hosting bilgisi sızmıyor. Sertifika `*.qoder.com`/`qoder.com` kapsamıyor (TLD ayrı: `qoder.com` → 139.95.0.9/139.95.4.188, **anycast**, San Mateo/US).

## 15.3 Açık port yüzeyi (sınırlı, 3 sn timeout)

| Port | 8.223.13.163 | 47.57.188.188 |
|---|---|---|
| 443 | **AÇIK** (ht​​tps, 200 `pong`) | **AÇIK** |
| 80 | **timeout** (filtered — red bile yok) | **timeout** |
| 22 / 8080 / 8443 / 3306 / 6379 | kapalı/filtered | kapalı/filtered |

→ Saldırı yüzeyi **yalnız 443**'e indirgenmiş; yönetim portu sızdırmıyor (iyi sertleştirme).

## 15.4 Servis davranışı (her iki IP üzerinden doğrulandı)

```
GET https://api2.qoder.sh/algo/api/v1/ping  (--resolve → 8.223.13.163)  -> 200 pong
GET https://api2.qoder.sh/algo/api/v1/ping  (--resolve → 47.57.188.188)  -> 200 pong
başlıklar: Server gizli, Set-Cookie: acw_tc=… (Alibaba WAF), x-request-id, ga-request-id,
          x-envoy-upstream-service-time, vary: Origin
```

- `acw_tc` = **Alibaba Cloud WAF** (Anti-DDoS/WAF) cookie'si; `x-envoy-upstream-service-time` = Envoy.
- Header'larda sürüm/teknoloji sızdıran `Server:` **yok** (iyi).
- Hata gövdeleri Spring Boot formatında (`timestamp/status/error/path`).

## 15.5 Tüm `*.qoder.sh` düğümlerinin IP haritası (2026-11-08)

| Host | A kayıtları | GA CNAME | Rol |
|---|---|---|---|
| `api1.qoder.sh` | 8.212.120.142, 8.223.7.120 | ga-bp138nteqdngrssldlyg0.**aliyunga0017** | infer #1 |
| **`api2.qoder.sh`** | **8.223.13.163, 47.57.188.188** | ga-bp1giuo8szw4jzbd1bjf4.**aliyunga0019** | infer #2 |
| `api3.qoder.sh` | 8.212.20.107, 47.57.13.70 | ga-bp12qa4yfio8dm28febz2.**aliyunga0018** | infer #3 |
| `openapi.qoder.sh` | 8.212.124.35, 47.57.243.249 | ga-bp1ffcpb88nkvl9saz78t.**aliyunga0019** | API + remote |
| `center.qoder.sh` | **8.212.124.35, 47.57.243.249** | **aynı CNAME** | telemetri/feedback — *openapi ile aynı gateway* |
| `repo1.qoder.sh` | 8.217.80.204, 47.242.109.140 | ga-bp1fc61o7efwbt4j6vo3c.**aliyunga0018** | codebase index #1 |
| `repo2.qoder.sh` | 8.210.159.229, 47.243.240.217 | ga-bp1gmso77nniauv3iaeve.**aliyunga0019** | codebase index #2 |
| `qts1/2/3.qoder.sh` | **üçü de 8.210.31.16, 8.218.79.62** | ga-bp1ngj3ukcc5ao9cokv0u.**aliyunga0018** | remote agent (tek küme) |
| `download.qoder.com` | 47.242.29.43, 8.210.184.122 | ga-bp1uzk647e9vr87lw888g.**aliyunga0019** | güncelleme indirme |
| `qoder.com` | 139.95.0.9, 139.95.4.188 | – (anycast) | web/auth |

**Mimari çıkarımı:**
1. Her mantıksal servis **2 IP'li GA havuzu** (aktif/aktif).
2. `openapi` ve `center` **aynı GA instance'ını** paylaşıyor → aynı L7 havuzu tek hata noktası.
3. `qts1-3` **aynı 2 IP** → “3 ayrı remote-agent node” aslında **tek küme** (isim çokluğu yanıltıcı).
4. Tüm trafik **Alibaba Cloud (AS45102)** üzerinden; hiçbir düğümde PTR/rDNS yok → altyapı gizleme.

## 15.6 Risk değerlendirmesi (IP odaklı)

| ID | Bulgu | CWE | CVSS | Durum |
|---|---|---|---|---|
| F-29 | İki infer IP'si **tek ASN/tek sağlayıcı** (AS45102) ve `openapi`+`center` aynı GA instance'ı → tedarikçi kesintisi tüm ürünü düşürür | CWE-1104 | 4.0 (kullanılabilirlik) | Kanıtlı |
| F-30 | `qts1..3` aynı IP çifti → “bölgesel yedeklilik” **yok**, tek hata noktası | CWE-1188 | 3.5 | Kanıtlı |
| F-31 | Sadece 443 açık, 80 filtered, PTR yok, Server header yok → **iyi sertleştirme** (negatif bulgu) | – | – | Kanıtlı |

---

# 16) F-26 GENİŞLETME — sürüm bayrağı ve `code/sessions`

## 16.1 `X-Qoder-Remote-Api-Version` zorlanmıyor

```
GET /api/v1/remote/environments?type=cloud  (version: 2) -> 200
GET /api/v1/remote/environments?type=cloud  (version: 3) -> 200
GET /api/v1/remote/environments?type=cloud  (version: 5) -> 200      <-- gelecek sürüm de kabul
```

→ Bayrak **tamamen tavsiye niteliğinde**; sunucu istemci sürümünü ayırt etmiyor. Protokol evrimi
(P-01) için güvenlik sınırı olarak kullanılamaz (CWE-1059, CVSS 2.0).

## 16.2 `code/sessions` API'si de bearer-only

| İstek | Yanıt | Yorum |
|---|---|---|
| `GET /api/v1/remote/code/sessions` | **404 NotFound** | liste rotası yok |
| `POST /api/v1/remote/code/sessions {}` | **400 `BadRequest` — “title is required”** | rota **var**, bearer yeterli, **HMAC yok** |

SDK'ya göre bu ailenin devamı: `POST /api/v1/remote/code/sessions/{id}/worker` (worker register),
`…/worker/artifacts/uploads`, `…/worker/artifacts/{name}/complete`. Worker, oturuma özel
**`worker_jwt`** ile konuşuyor (`withBearerTokenLiteral(e.worker_jwt)`) — yani yetki **iki katmanlı**: kullanıcı bearer'ı → oturum → worker JWT.

**F-26 genişletilmiş hali:** imza doğrulaması **yalnız** `api2/algo/api/v2/model/list` gibi birkaç uçta var;
`remote/sessions`, `remote/code/sessions`, `remote/environments` ailesi **bearer-only**. Bu, aynı ürün içinde
**tutarsız yetkilendirme** (CWE-863) tablosunu genişletir → CVSS 4.3 korunur, etki alanı büyür
(oturum açma + kod oturumu açma + worker kaydı).

| ID | Bulgu | CWE | CVSS | Durum |
|---|---|---|---|---|
| F-32 | `code/sessions` oluşturma bearer-only (imza yok); worker kaydı ayrı JWT ile | CWE-863 | 4.3 | Kanıtlı |
| F-33 | API sürüm bayrağı (2/3/5) zorlanmıyor, sürüm müzakeresi yok | CWE-1059 | 2.0 | Kanıtlı |

---

# 17) TAM YÜZEY TARAMASI — 181 endpoint şablonu, canlı durum haritası

## 17.1 Yöntem (sınırlı ve tekrarlanabilir)

1. **Envanter statikten üretildi** (fuzz değil): `agent-sdk` (33 MB) + `app-main` (12 MB) içindeki tüm
   `"/api|/algo/api|/sash|/apphub|/v1/..."` şablonları → **181 benzersiz şablon** (`raw\s28_paths.txt`).
2. **Tarama**: yalnız **GET**, `{}` yer tutucular rastgele UUID ile, **250 ms aralık**, retry yok,
   gövde yok. Mutasyon kelimesi içeren 58 şablon (`create/update/delete/revoke/accept/upload/…`)
   **bilinçli olarak atlandı** (`raw\s29_scan.csv`).
3. Host eşlemesi: `/algo/*` → `api2.qoder.sh`, diğerleri → `openapi.qoder.sh`.

## 17.2 Sonuç özeti

| Durum | Adet | Anlamı |
|---|---|---|
| **200** | 23 | Kimlik doğrulamalı erişilebilir, veri döndü |
| 400 | 15 | Rota **var**, parametre/gövde eksik |
| 403 | 2 | İmza (HMAC) gerekli |
| 404 | 63 | Rota yok **veya** kaynak yok |
| atlandı | 58 | Mutasyon riski → denenmedi |

## 17.3 Canlı 200 veren uçlar ve sızdırdığı veri sınıfı

| Uç | Veri sınıfı |
|---|---|
| `/api/v1/userinfo`, `/api/v3/user/status` | kimlik + plan + `allow_byok` + `nextResetAt` (PII) |
| `/api/v2/user/plan`, `/api/v2/quota/usage`, `/sash/api/v2/me/usage` | plan/kota |
| `/sash/api/v1/ai-conversations/credits-summary` | **peakCredits 131.19 (2026-11-05), totalCredits 393.13** |
| `/sash/api/v1/ai-conversations/credits-heatmap` (12 KB) | günlük kullanım ısı haritası |
| `/sash/api/v1/ai-conversations/seat-activity` | oturum/seat aktivitesi |
| `/sash/api/v1/me/achievements` | içerik meta verisi (`import_kind=memory`, `imported_count=37`, `source_product=quest`) |
| `/api/v1/me/data-policy` | `share_enabled=true`, `stored_share_enabled=true`, `can_update=false` |
| `/api/v1/me/partner_plans` | partner plan durumu (`{}` benzeri, 3 B) |
| `/api/v1/remote/environments` | **model kataloğu + fiyat çarpanları + networking** |
| `/api/v1/remote/sessions` | oturum listesi (başlık, model, origin, permission_mode) |
| `/api/v1/collaboration/{discussions,projects,team-profiles,users/me,me/notifications,users/me/favorites}` | takım/işbirliği verisi |
| `/apphub/api/v1/sites/template-categories` | site şablon kategorileri |
| `/algo/api/v1/ping`, `/algo/api/v2/service/region/endpoints` | sağlık + topoloji (auth'suz) |

## 17.4 Çıkarım (infer) tarafı — imza dağılımı

| Uç | Yöntem | Sonuç | İmza? |
|---|---|---|---|
| **`/algo/api/v2/service/pro/sse/agent_chat_generation`** | POST | **500** (boş gövde) — **gerçek sohbet SSE ucu** | **YOK** (bearer yeter) |
| `/algo/api/v1/webSearch/oneSearch?Encode=1` | POST | **500** (boş gövde) | **YOK** |
| `/algo/api/v2/service/voice/polish` | POST | **200** + `{"success":false,"msgCode":400,"message":"messages must not be empty"}` | YOK |
| `/algo/api/v2/service/pro/imageSearch?Encode=1` | POST | **403 `Signature invalid`** | **VAR** |
| `/algo/api/v2/byok/check`, `/algo/api/v2/byok/config` | POST/GET | **403 `Signature invalid`** | **VAR** |
| `/algo/api/v2/model/list?Encode=1` | GET | **403 `Signature invalid`** | **VAR** |

> **Kritik:** Ürünün gözü olan **sohbet üretim ucu imza istemiyor**; imza yalnız katalog/BYOK/görsel arama
tarafında var. Yani “HMAC korumalı” varsayımı yalnız kısmi.

## 17.5 Yeni bulgular

| ID | Bulgu | Sınıf | CWE | CVSS | Durum |
|---|---|---|---|---|---|
| **F-34** | `agent_chat_generation` ve `oneSearch` **boş gövdeyle 500** döndürüyor (doğrulama yok, iş mantığına düşülüyor); uçlar **imzasız** | Girdi doğrulama | CWE-20 / CWE-755 | 5.0 | **Kanıtlı** |
| **F-35** | `voice/polish` hata durumunda **HTTP 200** + hata gövdesi (durum kodu yanlış) | API hijyeni | CWE-684 | 2.0 | **Kanıtlı** |
| **F-36** | Kredi/kullanım telemetrisi (`credits-summary`, `credits-heatmap`, `seat-activity`, `achievements`, `v3/user/status`) tek bearer ile erişilebilir; token hırsızı **kullanım profili + PII** çıkarır | Bilgi ifşası | CWE-200 | 4.3 | **Kanıtlı** |
| **F-37** | İmza zorlaması uçlar arasında **tutarsız**: sohbet/web arama açık, katalog/BYOK/görsel arama kapalı | Yetkilendirme | CWE-863 | 4.6 | **Kanıtlı** |

## 17.6 Artefaktlar

```
raw\s28_paths.txt       181 şablon, gruplu
raw\s28_paths.txt.list  düz liste
raw\s29_scan.txt        sonuç özeti (200/400/403/404)
raw\s29_scan.csv        host,path,status,bytes (makine okunur)
raw\s25_remote_api.txt  /remote* istemci yüzeyi (SDK)
raw\s26_employee.txt    employee kavramı (istemcide yok)
```

---

# 18) SINIRI ZORLADIK — imza motoru (WASM) söküldü

## 18.1 Neden JS'de bulunamadı?

`prepareRequest` / `prepareInferRequest` JS değil: SDK'daki sınıf doğrudan **WASM**'a bağlanıyor
(`Kt.qodercontext_prepareInferRequest`, `__wbindgen_*`). Yani **COSY imzası Rust→WASM'da** üretiliyor
(anti-tamper). JS tarafında anahtar/header yok.

## 18.2 Modül çıkarımı

- SDK içinde **6 adet inline base64 WASM** bulundu; en büyüğü (1.38 MB) `tree_sitter_bash` (parser) çıktı.
- İmza modülü: **298.606 bayt**, adı **`qoder_auth_wasm`** → `raw\qoder_sign_ctx.wasm` (kaydedildi).
- Export'lar: `qodercontext_new`, **`qodercontext_prepareRequest`**, **`qodercontext_prepareInferRequest`**,
  `qodercontext_refreshAuthFields`, `qodercontext_get_external_providers_access`,
  `generate_runtime_auth_fields`, `profileencryptor_header`.

## 18.3 WASM veri bölümünden çıkan protokol (kanıt)

```
/sign_d?host=<host>&query=A&t=<ts>&s=<sig>          <-- imza servisi çağrısı
http://203.107.1.1/../sign_d?host=…&query=A&t=…&s=…  <-- HTTPDNS bootstrap IP'si üzerinden, DÜZ HTTP (!)
Bearer COSY            (Authorization öneki)
authsigncosy           (imza şeması adı)
Date · Appcode · Signature · X-Model-Key · X-Model-Source
Accept: text/event-stream · Cache-Control: no-cache · Connection
/api/v2/service/       (çıkarım yolu öneki)
Key must be 16 bytes, got …        (profil/AES anahtarı 16 bayt)
HKDF expand: 32-byte output is always valid
"2FyLCB3YXIgbmV2ZXIgY2hhbmdlcw=="  ->  ", war never changes"  (geliştirici easter egg'i)
```

Rust crate izleri (panic yolları): `sha2-0.1`, `hmac-0.1`, `der`/ASN.1, HKDF, `getrandom`;
kaynak dosya: **`src/request_prepare.rs`**; derleyen kullanıcı yolu:
**`/Users/zhangxun/.cargo/registry/…`**.

Yani `403 {"code":"101","message":"Signature invalid"}` beklenen davranış:
imza = **COSY(HMAC-SHA256 + HKDF, 16 baytlık sunucu anahtarı, host+query+timestamp)**, anahtar oturumla gelir.

## 18.4 Canlı deneme: `/sign_d` herkese açık host'larda yok

```
GET https://openapi.qoder.sh/sign_d?host=api2.qoder.sh  -> 404
GET https://api2.qoder.sh/sign_d?host=api2.qoder.sh     -> 404
GET https://qoder.com/sign_d?host=api2.qoder.sh         -> 404 NotFound
```

→ İmza servisi **iç ağ / bootstrap-IP yolu** üzerinden çalışıyor; dışarıdan erişilemiyor.
İmzalı `model/list` bu yüzden **tamamlanamadı** (dürüst sınır).

## 18.5 Yeni bulgular

| ID | Bulgu | Sınıf | CWE | CVSS | Durum |
|---|---|---|---|---|---|
| **F-38** | İmza mantığı WASM'a taşınmış, anahtar istemcide yok → iyi tasarım (negatif bulgu) ama **tersine müh. zorlaştırma** | Savunma | – | – | Kanıtlı |
| **F-39** | WASM panic yolları **geliştirici kullanıcı adını + build yollarını** sızdırıyor (`/Users/zhangxun/.cargo/…`, `src/request_prepare.rs`) | Bilgi ifşası | CWE-209 | 2.5 | **Kanıtlı** |
| **F-40** | İmza servisi için **düz HTTP** bootstrap adresi (`http://203.107.1.1/../sign_d`) gömülü → o yol kullanılırsa MITM ile imza enjeksiyonu | Kanal güvenliği | CWE-319 | 5.9 | **Koşullu** (fallback'in aktifliği kanıtsız) |
| **F-41** | Profil şifreleme anahtarı **16 bayt** (`Key must be 16 bytes`) + `profileencryptor_header` → AES-128 sınıfı anahtar, oturumdan geliyor | Kriptografi | CWE-326 | 3.1 | Kanıtlı (tasarım) |

## 18.6 Artefaktlar

```
raw\qoder_sign_ctx.wasm   298.606 B — imza modülü (qoder_auth_wasm)
raw\qoder_signer.wasm     1.380.769 B — tree_sitter_bash (ilgisiz, en büyük aday)
raw\s31_wasm.txt / s32_wasm_signer.txt   export + string dökümü
raw\s30_signer.txt        JS tarafı imza izleri (WASM bağlantısı)
```

> **Sınır beyanı:** İmzalı uçlara (`model/list`, `byok/*`, `imageSearch`) yetkisiz erişim **denenmedi/başarılmadı**.
> Yapılan: kendi token'ımızla **dokümante edilmiş** çağrılar + statik WASM analizi.

## 18.7 Düğüm izolasyonu testi (tamamlayıcı)

| Host | `/algo/api/v1/ping` | `/api/v1/userinfo` | `/` |
|---|---|---|---|
| `repo1.qoder.sh` | **200** | 404 | 404 |
| `repo2.qoder.sh` | **200** | 404 | 404 |
| `qts1.qoder.sh` | **200** | 404 | 404 |
| `center.qoder.sh` | **200** | **200** | 404 |
| `download.qoder.com` | 404 | 404 | **403** (listing yasak) |

- `repo*`/`qts*` ortak gateway şablonunu (`/algo/*` sağlık ucu) paylaşıyor ama **openapi rotalarını sunmuyor** → servis izolasyonu doğru.
- **`center` = `openapi`** doğrulandı (aynı origin; §15.5 tahmini kanıtlandı) → aynı GA instance'ı iki farklı marka adı altında.
- `download.qoder.com` nesne depolama: dizin listesi 403, API yok.

---

# 19) WASM SATIR SATIR — `qoder_auth_wasm` sökümü

## 19.1 Modül anatomisi (298.606 B)

| Section | Boyut | Not |
|---|---|---|
| type | 357 B | **45 imza** |
| import | 1.915 B | **31 wasm-bindgen importu** |
| function | 774 B | **772 tanımlı fonksiyon** |
| table / memory / global | 7 / 3 / 9 B | tek tablo + bellek |
| export | 923 B | **34 export** |
| element | 421 B | dolaylı çağrı tablosu |
| code | **237.359 B** | wasm bytecode (773 fonksiyon gövdesi) |
| data | 56.798 B | string + sabitler |

## 19.2 Import'lar (JS ↔ WASM köprüsü, 31 adet)

`__wbg_getRandomValues_*` (2 varyant) · `__wbg_randomFillSync_*` · `__wbg_crypto_*` ·
`__wbg_msCrypto_*` · `__wbg_node_*` · `__wbg_process_*` · `__wbg_versions_*` · `__wbg_require_*` ·
`__wbg_now_*` (→ `Date.now()`) · `__wbg_new_with_length_*` / `__wbg_length_*` / `__wbg_subarray_*`
(→ `Uint8Array`) · `__wbg_static_accessor_{GLOBAL,GLOBAL_THIS,SELF,WINDOW}` · wasm-bindgen throw/cast.

> Yani **rastgelelik ve zaman JS'ten** (`crypto.getRandomValues`, `Date.now`), kripto matematiği WASM'da.

## 19.3 Export tablosu (34) — kripto API'sinin tamamı

| Export | İmza | İşlev |
|---|---|---|
| `qodercontext_new` | 9×i32 | Oturum bağlamı (token, cihaz, sürüm) |
| `qodercontext_prepareRequest` | **14×i32** | İmzalı istek üretimi (ana motor) |
| `qodercontext_prepareInferRequest` | 10×i32 | Çıkarım ucu için özel imza |
| `qodercontext_refreshAuthFields` | 4×i32 | Auth alanlarını yenile |
| `qodercontext_get_external_providers_access` | 2×i32 | BYOK/dış sağlayıcı kapısı |
| `requestresult_url` / `_headers` / `_headerCount` / `_body` | — | Üretilen isteğin parçaları |
| `credential_storage_encrypt/decrypt` | 5×i32 | **Token/credential kasası** |
| `model_cache_encrypt/decrypt` | 5×i32 | **`catalog-v7` (QMC) çözücüsü** |
| `decrypt_server_response` | 3×i32 | **`Encode=1` yanıt şifresi** |
| `profile_encrypt` / `profileencryptor_new` / `_header` / `_encryptChunk` | — | Profil şifreleme (parçalı) |
| `generate_runtime_auth_fields` | 3×i32 | Çalışma-zamanı imza alanları |
| `build_httpdns_url` / `get_httpdns_account_id` / `_config` / `_secret_key` | — | **HTTPDNS** istemcisi |
| `get_profile_key_fingerprint` | 1×i32 | Anahtar parmak izi |
| `get_external_providers_feature_gate_fallback` | 1×i32 | Özellik kapısı yedeği |

## 19.4 İmza protokolü — byte düzeyinde

```
@0x00B1  'http://203.107.1.1/'      <- HTTPDNS bootstrap IP'si (düz HTTP)
@0x00C6  '/sign_d?host='            <- imza servisi yolu
@0x00D5  '&query=A&t='              <- query=A sabiti + timestamp
@0x00E2  '&s='                        <- imza parametresi
@0x00E8  'Bearer COSY.'             <- Authorization öneki (COSY)
```

Birleştirilmiş istek: **`GET http://203.107.1.1/sign_d?host=<host>&query=A&t=<ms>&s=<imza>`**
— `t` = `Date.now()` (import `__wbg_now`), `s` = WASM'da hesaplanan imza. Elde edilen başlıklar
`Date · Appcode · Signature · X-Model-Key · X-Model-Source` olarak isteğe eklenir.

## 19.5 Kripto yığını (string kanıtı)

```
@0x05A3 'AES-256-GCM chunk encrypt failed: '   -> profil parçalı AES-256-GCM
@0x05C9 'RSA-OAEP encrypt failed: '            -> anahtar sarma RSA-OAEP
@0x05E5 'AES-GCM encrypt failed: '
@0x061F 'AES-GCM decrypt failed: '
@0x0160 'Key must be 16 bytes, got '          -> 16-bayt profil anahtarı
@0x06B3 '{"version":"v1","requestId":"'    -> auth zarfı başlangıcı
@0x06D2 '","info":"'  @0x06DE '","cosyVersion":"'  @0x06F1 '","ideVersion":""}'
@0x0705 '{"account_id":"'  @0x0716 '","secret_key":"'   -> HTTPDNS kimlik JSON'u
```

Crate izleri: `sha2-0.1`, `hmac-0.1`, HKDF, `num-bigint-dig-0.8.6`, `base64-0.22.1`,
`generic-array-0.14.7`, `der`/ASN.1; derleyici: **rust 1.93.0 / aarch64-apple-darwin**.

## 19.6 Bulgular

| ID | Bulgu | Sınıf | CWE | CVSS | Durum |
|---|---|---|---|---|---|
| **F-42** | Profil/credential verisi **AES-256-GCM** + anahtar **RSA-OAEP** ile sarılmış, token'lar ayrı kasada → tasarım sağlam (negatif bulgu) | Kriptografi | – | – | Kanıtlı |
| **F-43** | HTTPDNS kimlik bilgileri (`account_id`, `secret_key`) **düz JSON** olarak WASM'da taşınıyor; sızarsa DNS yanıtı zehirlenebilir | Kimlik bilgisi | CWE-522 / CWE-441 | 5.5 | Kanıtlı (tasarım) |
| **F-44** | Bootstrap/imza çağrısı **`http://203.107.1.1/…` (düz HTTP)** → MITM ile imza/DNS enjeksiyonu; TLS'e yükseltme yok | Kanal güvenliği | CWE-319 | **6.5** (F-40'ın yükseltilmiş hali) | **Koşullu** (fallback aktivasyonu kanıtsız) |
| **F-45** | Build provenance sızıntısı: `/Users/zhangxun/.cargo/…`, `rsproxy.cn-e3de039b…`, rust 1.93.0 aarch64-apple-darwin, `src/request_prepare.rs` | Bilgi ifşası | CWE-209 | 2.5 | Kanıtlı |
| **F-46** | `decrypt_server_response` + `model_cache_decrypt` WASM içinde: yanıt/katalog şifresi **istemci tarafında** çözülüyor (anahtar oturumdan) → sunucu tarafı şifreleme tek başına bütünlük sağlamaz | Kriptografi | CWE-320 | 3.4 | Kanıtlı (tasarım) |

## 19.7 Nerede durduk (dürüst sınır)

İmzayı **yeniden üretmek** için `qodercontext_new`'e verilen **oturum anahtarı** gerekiyor; bu anahtar sunucudan
(login/jobToken akışı) geliyor ve WASM içinde tutuluyor. Elimizde:
- imza **URL şablonu** ✔, **başlık seti** ✔, **kripto primitifleri** ✔, **export imzaları** ✔,
- ama **COSY anahtarı** ✘ → `model/list` gibi imzalı uçlar hâlâ 403.

Devam için gereken: WASM'ı `wasm-bindgen` glue'su ile Node'da ayağa kaldırıp `qodercontext_new` girdilerini
tersine çıkarmak (772 fonksiyonun `qodercontext_new` alt ağacı ≈ 50–80 fonksiyon) ve 16 baytlık anahtarın
nereden türetildiğini bulmak. Bir sonraki adım bu olabilir.

Artefaktlar: `raw\qoder_sign_ctx.wasm`, `raw\s33_wasm_parse.txt`, `raw\s34_wasm_exports.txt`.

---

# 20) `qodercontext_new` — “9 girdi” ÇÖZÜLDÜ

## 20.1 JS sarmalayıcı (wasm-bindgen glue, bundle içinde)

```js
constructor(A,e,t,i){                       // JS: 4 argüman
  l=im(A), c=im(e), Q=im(t), n=QX(i)?0:im(i);
  Kt.qodercontext_new(a, l,g, c,B, Q,E, n,r);   // WASM: retptr + 4×(ptr,len) = 9 slot
}
prepareRequest(A,e,t,i,n,r){ ... }             // JS: 6 argüman → WASM 14 slot
prepareInferRequest(A,e,t,i){ ... }            // JS: 4 argüman → WASM 10 slot
```

## 20.2 Gerçek çağrı yeri (ölümcül kanıt, @0x011E7188)

```js
let r = await QoderCredentialStorage.getMachineId();      // 1) machine id
let { QoderContext: s } = await initWasm();
let a = new s(
        r,                                                // 1) machineId
        COSY_VERSION,                                     // 2) "1.1.64"
        JSON.stringify({uid:"", encrypt_user_info:"", key:""}),  // 3) userInfo (anonimde BOŞ)
        JSON.stringify(getClientMetadata())               // 4) client metadata
);
let e = a.prepareRequest(host, "/api/v3/service/region/endpoints", "GET", "sign", undefined, undefined);
```

**Girdi haritası:**

| # | Argüman | Kaynak | Değer (bu makinede) |
|---|---|---|---|
| 1 | `machineId` | `~/.qoder/.auth/machine_id` (36 B) | okunabilir ✔ |
| 2 | `COSY_VERSION` | sabit `s5 \|\| "1.1.64"` | `"1.1.64"` |
| 3 | `userInfo` | `{uid, encrypt_user_info, key}` — anonim yolda **boş** | anonimde `""` ✔ |
| 4 | `clientMetadata` | `getClientMetadata()` | `COSY_MACHINE_OS = x86_64_win32`, hostname hash… |

Yardımcı sabitler: `COSY_MACHINE_OS=<arch>_<platform>`, `COSY_MACHINE_HOSTNAME=norm(hostname)`,
`P6A="/api/v3/service/region/endpoints"`, `Xri="/api/v5/…"`; `auth` modunda ek başlık: **`x-gw-user-id`**.

## 20.3 Neden `region/endpoints` auth'suz çalışıyor?

Çünkü imza **“sign” modunda ve anonim bağlamla** üretiliyor — `uid="", key=""`. Yani imza sadece
**machineId + COSY_VERSION + metadata + t**'den türüyor. Bu yüzden:
`GET /algo/api/v2/service/region/endpoints` → **200** (token'sız), `model/list` → **403** (`auth` modu,
`uid`+`key` gerekir).

## 20.4 Kapatılan / açık kalan

| Soru | Durum |
|---|---|
| İmza şablonu ve URL | ✔ çözüldü (`/sign_d?host=&query=A&t=&s=`) |
| Başlık seti | ✔ çözüldü (`Date, Appcode, Signature, X-Model-Key, X-Model-Source`) |
| WASM export/import/imza haritası | ✔ çözüldü (34 export, 31 import, 772 fonksiyon) |
| `qodercontext_new` girdileri | ✔ çözüldü (4 arg → 9 slot) |
| COSY sürümü / makine sabitleri | ✔ `1.1.64`, `<arch>_<platform>` |
| **Anonim imza üretimi** | ✔ matematiksel olarak mümkün (machineId + sabitler elimizde) |
| **Auth'lu imza** (`model/list`, `byok/*`, `imageSearch`) | ✘ `userInfo.key` (16 B) + `encrypt_user_info` sunucu oturumundan geliyor |

## 20.5 Bulgular

| ID | Bulgu | Sınıf | CWE | CVSS | Durum |
|---|---|---|---|---|---|
| **F-47** | İmza bağlamı **makine kimliğine** bağlı; `machineId` diskte düz metin (`~/.qoder/.auth/machine_id`) | Kimlik | CWE-312 | 3.7 | Kanıtlı |
| **F-48** | Anonim imza yolu (`sign` + boş userInfo) auth'suz uçlara imza üretebiliyor → imza tek başına yetki değil | Yetkilendirme | CWE-863 | 3.9 | Kanıtlı |
| **F-49** | Auth'lu imza için sunucudan gelen 16 B anahtar gerekiyor → **anahtar istemciye iniyor**; bellek dump'ı ile imza taklidi teorik olarak mümkün | Kriptografi | CWE-522 | 5.0 | Kanıtlı (tasarım) |

## 20.6 Bir sonraki (ve son) adım

`wasm-bindgen` glue'sunu Node'da ayağa kaldırıp **anonim bağlamla** imza üretmek teknik olarak mümkün
(elimizde: modül, machineId, COSY_VERSION=1.1.64, metadata). Ancak `model/list` gibi **auth'lu** uçlar için
gereken `{uid, encrypt_user_info, key}` üçlüsü **yalnız çalışan süreç belleğinde** dir (sunucu verir).
Bu nedenle:

- **Statik olarak gidilebilecek son nokta buradır.**
- Auth'lu imzayı kırmak = **canlı süreç belleği okumak** (bellek dump + WASM heap taraması) → ayrı bir
  yetki/iş kolu ve ciddi zaman maliyeti.

> Raporlama açısından: imza mekanizması **uçtan uca haritalandı**; sadece 16 baytlık oturum anahtarı
eksik. Bu, “kırılamaz” değil ama “tek başına statik analizle kırılamaz” demektir.
