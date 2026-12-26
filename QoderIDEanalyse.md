```           YGCODES ALL RIGHT RESERVED  : Project 3044
################################################################################
#                                                                              #
#                     C  O  N  F  I  D  E  N  T  I  A  L                       #
#                                                                              #
#                                    #
#      This file contains reverse-engineering findings; it must not be         #
#      disclosed externally.                                                   #
#                                                                              #
################################################################################
```

# SONUÇ — what is *:\qqds? (single-file summary)

**Answer (short):** These are not a program. **They are the "sections" of a single Windows x64 PE file dumped into separate files.** Each file name is a section name of the original PE. The content belongs to a single application: **a statically linked giant x64 executable based on Electron 42.11.18 / Chrome 148.0.7778.280 (PDB name: `electron.exe.pdb`).**

Total ~235,330,850 bytes (224 MiB). The PE headers (DOS/NT header), the import descriptor array and the real `.rsrc` are **missing from the dump** → we are facing a lossy section-dump.

---

## 1) File inventory

| File | Size | Entropy | Zero % | What it is (evidence) |
|---|---|---|---|---|
| `.text` | 185,297,815 | 6.54 | 9.9 | x64 machine code. 449,522 functions (`94.9%` coverage) |
| `.rdata` | 41,579,248 | 6.46 | 17.5 | Read-only data: crypto tables, strings, embedded JS, tail of `.idata`+`.xdata` |
| `.data` | 1,870,848 | 3.06 | 65.7 | RW data; 15.2% of qword slots are valid image pointers |
| `.pdata` | 5,394,264 | 6.95 | 1.7 | 449,522 `RUNTIME_FUNCTION` records (12 bytes each) |
| `.reloc` | 1,160,052 | 5.48 | 2.8 | 3,124 blocks / 567,530 DIR64 (type 10) fixups |
| `.tls` | 2,025 | 0.20 | 97.9 | Nearly empty page (does not look like a TLS directory) |
| `CERTIFICATE` | 14,832 | 7.62 | 0.8 | `WIN_CERTIFICATE` (dwLength=0x39F0, rev=0x0200, type=2 → PKCS#7) |
| `.rodata` | 4,576 | 4.58 | 27.0 | Numeric tables (values with 8/4/16/64 strides) |
| `_RDATA` | 500 | 4.43 | 5.8 | 4-byte table in `0x02FFxxxx` form (grouped) |
| `LZMADEC` | 4,593 | 6.05 | 9.0 | x64 code fragment (1,427 instructions) |
| `malloc_h` | 1,603 | 6.28 | 9.6 | x64 code fragment = **Chromium PartitionAlloc** |
| `.fptable` | 256 | 0.00 | 100 | All zeros |
| `prot` | 147 | 0.00 | 100 | All zeros |
| `CPADinfo` | 56 | 0.77 | 89.3 | `"daPC8"` + `01 00 00 00` magic record |
| `.rsrc_1` | 35 | 2.74 | 0 | `PADPADDINGXXPADDINGXXPADDING` padding text |

SHA-256 digests: `sonuc/raw/s0_hashes.txt`

## 2) Reconstructed memory map (evidenced)

- `.text` = RVA `0x1000` → **evidence:** the `BeginAddress` fields in `.pdata` start at `0x1000`.
- `.data` = RVA `0xD860000` → **evidence:** 82 `/GS` prologues go to address `0xD860040` via `[rip+X]`; the value at `.data+0x40` is `0x00002B992DDFA232` = MSVC's known default `__security_cookie` constant.
- `.rdata` ≈ RVA `0xB0B8000` (±1 page) → **evidence:** all 449,431 unwind-info pointers fall inside the `.rdata` range; `.reloc` first `PageRVA`=`0x0B0DB000`.
- ImageBase = **`0x140000000`** → **evidence:** the pointers in `.reloc` slots have the form `0x140000000+RVA` and `69.5%` of them land inside the image range (`.text` 338,204, `.rdata` 49,891, `.data` 4,344 hits).
- Total virtual size ≥ `0x0E0C2000` (`.reloc` largest page RVA is `0x0E0C1000`).

## 3) Code (.text) characteristics

- Average function: p50 = 198 bytes, p99 = 3,379, largest = 509,418.
- 359,530 instructions in 3,398 function samples: `mov 34%`, `call 6.9%`, `lea 6.7%`, `cmp 4.8%`; RIP-relative operand ratio **4.51%**.
- Prologues `push rsi / push r15 / push r14 / sub rsp,0x38` → **clang-cl (Chromium default)**; no frame pointer, `/GS` present (83 `xor rax,rsp`).
- Padding: `0xCC` 4,591,248 bytes (**2.478%**), runs of ≥8 `CC` 300,724 → normal alignment padding.
- **No packing/encryption:** entropy stays at 6.2–6.9 across all 177 MB (packed would be ~7.9); no UPX/VMProtect/Themida signature; `MZ` occurs 147 times but there are **no valid embedded PEs** (0).

## 4) Data formats

- `.pdata`: 449,522 × `{Begin,End,UnwindRVA}`; all sorted, `99.98%` of unwinds are inside `.rdata`.
- `.reloc`: all type 10 (DIR64) + 1,434 type 0 (ABSOLUTE/padding); target distribution `.rdata` 531,742, `.data` 35,358 → predominantly **vtable** fixups.
- `.rdata` internal structure: from `0x00` onward, OpenSSL/BoringSSL CRYPTOGAMS constants (`expand 32-byte k` ChaCha20, Montgomery, SHA1/256/512, GHASH, AES-NI, AES-GCM); ASCII density in the middle block is `99.2%` (Chromium/Node message strings); the `0x2765000`–`0x27A8000` range is **`.xdata`** (unwind records of 230,809 functions on a single page); at the tail **`.idata`** (DLL names + `IMAGE_THUNK_DATA` arrays, ordinal imports in `0x8000000000000000|ordinal` form).
- `.data`: `0xFFFFFFFF80000000` (sign mask), `0x142FA51D0` (→ `.text` pointer), `0x00002B992DDFA232` (GS cookie), 61 zero blocks ≥256 bytes.
- Embedded **8 webpack JS bundles**: `browser_init`, `isolated_bundle`, `node_init`, `preload_realm_bundle`, `renderer_init`, `sandbox_bundle`, `utility_init`, `worker_init`.
- Protobuf descriptors (`chrome.cros.reporting.proto`, `optimization_guide.proto`…), ICU 78, Skia, V8, perfetto, tflite, crashpad traces.

## 5) Dependencies

- Static: Chromium + Node.js + ICU + Skia + BoringSSL + libuv + zlib + protobuf + perfetto.
- Dynamically loaded DLL names (verified as text): `ffmpeg.dll`, `GDI32.dll`, `CFGMGR32.dll`, `VERSION.dll`, `WINMM.dll`, `WS2_32.dll`, `KERNEL32.dll`, `ntdll.dll`, `CRYPT32.dll`, `DWrite.dll`, `dbghelp.dll`, `dxgi.dll`, `dcomp.dll`, `dxcompiler.dll`, `dxil.dll`, `vulkan-1.dll`, `vk_swiftshader.dll`, `libEGL.dll`, `directml.dll`, `webauthn.dll`, `powrprof.dll`, `WlanApi.dll`, `iphlpapi.dll` + accessibility hooks (`nvdahelperremote.dll`, `jhook.dll`, `gwhk64.dll`, `zslhook64.dll`, `dolwinhk.dll`, `outhelper_x64.dll`, `uiautomation.dll`).
- Version fingerprints: `Chrome/148.0.7778.280`, `Electron/42.11.18`, V8 `14.8.178.38`, `electron.exe` / `electron.exe.pdb` / `app.asar`.

## 6) Security / signature

- `CERTIFICATE` = Authenticode PKCS#7 (content type `1.3.6.1.4.1.311.2.1.4`), digest SHA-256, signature `sha256WithRSAEncryption`, **RFC3161 timestamp present** (`1.3.6.1.4.1.311.3.3.1`).
- Chain **verified** (openssl): `GlobalSign Root R3` → `Code Signing Root R45` → `GCC R45 EV CodeSigning CA 2020` → leaf certificate.
- Leaf: **O/CN = BRIGHT ZENITH PRIVATE LIMITED**, `serialNumber=202416120Z`, C=SG, serial no `2E4ED0A5654C00E20927F94C`, validity **2026-06-18 → 2027-09-07**.
- **Revocation check:** this serial number is **not** in the GlobalSign CRL (lastUpdate 2026-11-07, 1,282 records, valid signature) → **not revoked**.
- **Timestamp time: 2026-11-06 11:16:18 UTC** (the signing moment).
- Mitigations: `/GS` present, `endbr64` **0** (no CET/IBT), CFG dispatch pattern **0** (no `__guard_check_icall_fptr`) → CFG/CET appear to be disabled.
- Anti-debug: only Chromium's standard strings (`IsDebuggerPresent`, `NtQueryInformationProcess` etc. search strings); no intentional anti-analysis/obfuscation finding.

### Findings table

| ID | Finding | Class | CWE | CVSS | Status |
|---|---|---|---|---|---|
| F-01 | Dump incomplete: DOS/NT header, import descriptor array and real `.rsrc` missing → Authenticode digest cannot be verified | Integrity | CWE-345 | – | **Evidenced** |
| F-02 | The dump contains a 35-byte `PADDINGXX` padding instead of `.rsrc`; in the **real exe** `.rsrc` exists and the manifest is `asInvoker` / `uiAccess=false` | Integrity | – | 0.0 | **Resolved → §10.2** |
| F-03 | Accessibility hooks (`jhook.dll`, `zslhook64.dll`, `nvdahelperremote.dll`…) loaded by name; no control over the search path | DLL search path | CWE-427 | 6.5–7.8 (conditional) | **Conditional** |
| F-04 | No CFG/CET, only `/GS` → weak hardening against memory-corruption attacks | Hardening | CWE-693 | 3.7 (context) | **Evidenced** |
| F-05 | Electron 42.11.18 / Chrome 148.0.7778.280 component versions (CVE exposure depends on the version calendar) | Supply chain | CWE-1104 | variable | **Monitoring** |
| F-06 | `CPADinfo`, `LZMADEC`, `malloc_h`, `prot`, `_RDATA`, `.rodata`, `.fptable` are **real PE sections** (exact match in the Qoder IDE.exe v1.39.1 section table) — the names come from a custom linker/packer | – | – | **Resolved → §10.2** |
| F-07 | Signed, but a signature is not a "goodwill" guarantee; if the EV owner is the software's vendor itself, this is the expected state | Process | – | – | **Evidenced** |
| F-08 | Built-in on-device LLM API surface (`AIPromptAPI`, `AILanguageModel`, `on_device_model.mojom.*`) present in the build; if a flag/origin-trial is open, page JS can run a local model | AI API exposure | CWE-693 / CWE-770 | 3.7–5.3 (conditional) | **Conditional** |
| F-09 | No third-party AI provider endpoint (OpenAI/Anthropic/Gemini API/DeepSeek/Ollama…); the app's own AI backend is not in this EXE, it is in the `app.asar`/JS layer | Scope | – | – | **Evidenced** |

## 6.5) AI-owned APIs — critical API inventory (deep scan)

Scan: all 15 dump files, both ASCII and **UTF-16LE**; 5 key groups (provider hosts, wire-protocol paths, SDK symbols, Chromium on-device AI stack, vendor name).
Raw output: `sonuc/raw/s8_ai.txt`.

### A) Third-party AI provider API: **NONE**

`openai`, `anthropic`, `claude`, `gpt-4/gpt-4o`, `generativelanguage.googleapis.com`, `vertexai/aiplatform`, `deepseek`, `dashscope/qwen`, `moonshot/kimi`, `bigmodel/zhipu`, `volcengine/ark`, `hunyuan`, `ernie/baidubce`, `xfyun`, `groq`, `mistral`, `openrouter`, `huggingface`, `ollama/localhost:11434`, `azure openai` → **0 real hits** (ASCII + UTF-16).

False positives (context verified, unrelated to AI):
`cohere` 38 → "coherent"; `replicate` 13 → "replicate/replication"; `ernie` 1 → "**V**ernier"; the `completions`/`stream: true`/`tokenizer` hits → random bytes of the BoringSSL constant block at the start of `.rdata`; `cursor` 294 → mouse cursor; `mistral`, `ggml`, `torch` ("torch not supported") → isolated word matches.

### B) AI APIs ACTUALLY found in the build = **the Chromium on-device AI stack**

Mojo interfaces (RVAs relative to the `.rdata` base 0xB0B8000):

| Interface | Purpose | RVA |
|---|---|---|
| `blink.mojom.AIManager` + `AIManagerCreate{LanguageModel,Summarizer,Writer,Rewriter,Proofreader,Classifier}Client` | Renderer→browser AI factory (6 sub-APIs) | 0x0C4009FF–0x0C400CB4 |
| `blink.mojom.AILanguageModel`, `AIClassifier`, `AISummarizer`, `AIWriter`, `AIRewriter`, `AIProofreader`, `AIPageContentAgent` | Prompt / classification / summarization / writing / rewriting / proofreading / page-content agent | 0x0C400ADF, 0x0C413E61+ |
| `on_device_model.mojom.{OnDeviceModelService, OnDeviceModel, Session, StreamingResponder, ContextClient, DownloadObserver}` | Local model service, session, streaming response, model download | 0x0C409218–0x0C409688 |
| `on_device_model.mojom.{TextSafetyModel, TextSafetySession, AsrStreamInput, AsrStreamResponder}` | Prompt text-safety filter + local ASR (speech) stream | 0x0C4094C0–0x0C409540 |
| `optimization_guide.mojom.{ModelBroker, ModelSolution, ModelSubscriber}` | Model manifest/solution distribution | 0x0C642CBE, 0x0C6A4355, 0x0C6B3DD7 |
| `webnn.mojom.{WebNNContextProvider, WebNNContext, WebNNGraph, WebNNGraphBuilder, WebNNTensor, WebNNServiceIntrospection(+Client)}` | WebNN graph/tensor API (hardware-accelerated inference) | 0x0C42xxxx |

Names exposed to the JS/extension side: `AIPromptAPI`, `AIPromptAPIForExtension`, `AIPromptAPIForWorkers` (0x0C413E61/6D/85), `BuiltInAIAPIsEnabled` (0x0D2EA430), origin trial `aiLanguageModelOriginTrial` (0x0CE20078), `kLanguageModel` (0x0C221D90), `AILanguageModelPromptContent` (0x0C2220CB) and the full dictionary type: `LanguageModel{Temperature,TopK,PromptOptions,Message,MessageRole,MessageContent,ToolCall,ToolResult,ToolDeclaration,CreateOptions,CloneOptions,AppendOptions,ContextWindow}`.

Model/inference engines: `OptimizationGuideOnDeviceModel` component (0x0D301036), `OnDeviceModelWarmDrivers`, `on_device_model_print_compositor`; **LiteRT/TFLite** (0x0D352D7E+, `tflite.proto.{NNAPISettings,GPUSettings,HexagonSettings,XNNPackSettings,CoreMLSettings,EdgeTpuSettings,…}` 0x0CFFB3A8+), **ONNX Runtime** (`model%d.onnx` 0x0D35A06E, `webnn-ort-*` keys 0x0C4254B0+), **DirectML** (`directml.dll`).
Measurement metrics: `OptimizationGuide.ModelExecution.{OnDeviceFirstResponseTime,OnDeviceResponseCompleteTokens,OnDeviceExecuteModelResult,…}` (0x0C6B4228+).

### C) Google service hosts (not AI, but a data-flow surface)

`chromereporting-pa`, `chromewebstore`, `safebrowsing`, `passwordsleakcheck-pa`, `accountcapabilities-pa`, `translate`, `oauth2` + `oauthaccountmanager` (with `.mtls` variants), `people`, `classroom`, `tasks`, `c.bigcache`, `www.googleapis.com`, `www.gstatic.com`, `ssl.gstatic.com`. Header: `x-goog-api-key` (0x0D22B48D).
**Note:** `optimizationguide-pa.googleapis.com` and `aida.googleapis.com` are **not** present as literals → the on-device model service address is not in this dump.

### D) Interpretation

This EXE is the **stock Electron shell**; Qoder's own AI backend (chat/agent endpoints, API-key handling, model names) lives in the JS inside `resources/app.asar`, not here. Therefore, as "AI-owned critical APIs" in this dump, **only Chromium's local LLM/Prompt API** can be listed; it contains no provider secrets/keys/endpoints.
## 7) What are the odd files? (the main curiosity)

- **`malloc_h`**: Real x64 code. `call r12`, `lock cmpxchg`, `xor rax,0x4c833e95` → a slice of the **Chromium PartitionAlloc** allocator (prologue cut off, 356 instructions).
- **`LZMADEC`**: 4,593 bytes of x64-looking code, but **none of the 1,427 instructions has a RIP-relative operand**; in this image's real code the ratio is 4.5%. So this block is most likely **data** or a piece cut from another module — the claim that it is an "LZMA decoder" *could not be verified*.
- **`CPADinfo`** = `"daPC8\0"` + `1`; **`prot`** = 147 zeros; **`.fptable`** = 256 zeros; **`.rsrc_1`** = `PADDINGXX` padding → these are not working code, they are **tool/padding residue**.
- **`_RDATA` / `.rodata`**: numeric tables with the `0x02FFxxxx` pattern and 64/16/8 strides (codec/DSP-type lookup tables). Not a standard Electron section.
- Conclusion: **9 small files** (`.fptable`, `.rsrc_1`, `CPADinfo`, `LZMADEC`, `malloc_h`, `prot`, `_RDATA`, `.rodata`, `.tls`) do not behave like real PE sections; they were classified as leftover/mixed blocks produced by the dump tool.

## 8) Identification and confidence level

- Shell of an Electron-based desktop application: **high confidence** (PDB name, version strings, Electron templates).
- Product match: EV certificate owner **BRIGHT ZENITH PRIVATE LIMITED**, the company named in the footer of `qoder.com` / `docs.qoder.com` → **Qoder desktop application** (medium-high confidence, external source: qoder.com page footers, 2026-11-08).
  Secondary hint: the folder name `qqds`.

## 9) Method / reproducibility

The Python scripts in `sonuc/tools/` (Python 3.11 + capstone 5.0.7, openssl 3.x):
`s1_ident.py` (string/fingerprint), `s2_structs.py` (layout, `.reloc`/`.pdata`/`.tls` parsing), `s3_text.py` (ImageBase, `.text` scan, capstone), `s4_rdata.py` (`.rdata` intel, embedded objects), `s5_place.py` (blob placement, mitigations), `s6_imports.py` (`.idata` remnant).
Raw outputs: `sonuc/raw/`. Command: `python sonuc/tools/s2_structs.py` etc.

**Limits:** Because the headers are missing, the section order/count, `.rsrc`, the import descriptor array and the Authenticode digest **cannot be proven**; the RVA bases are evidenced for `.text` and `.data`, and for `.rdata` they carry a ±1 page tolerance. → **This limit was closed in §10** (the real exe was found and read).

---

# 10) DISK ANALYSIS — installations, app.asar and the REAL AI ENDPOINTS

> Method: **read-only** (Get-AuthenticodeSignature, PE parse, ASAR parse). **Nothing was written/deleted** in the installation directories; the extracted copy was made into `k:\qqds\sonuc\qoder_kaynak`.

## 10.1 Related installations found on the machine

| Exe | Size | Version | Signature owner (Get-AuthenticodeSignature) | Status | SHA-256 |
|---|---|---|---|---|---|
| `F:\Qoder IDE\Qoder IDE.exe` | 235,524,592 | 1.39.1 | **BRIGHT ZENITH PRIVATE LIMITED** (GlobalSign EV, serial 2E4ED0A5…) | **Valid** | `ecdfa4a77d05f89f89aea302738e6e64d3c15f48f5efd0450897635d48de0877` |
| `F:\Qoder\Qoder.exe` | 225,500,656 | 0.4.3 | BRIGHT ZENITH PRIVATE LIMITED | Valid | `6d9ec976ebe7f98e19358435ced91177986f28c98fc49db1d68968ce5e78f3da` |
| `…\Programs\Qoder CN\Qoder CN.exe` | 225,510,400 | 0.5.1 | **Alibaba Cloud Computing Co., Ltd.** (DigiCert) | Valid | `64fdec5a…` |
| `F:\Deepharm\DeepSeek Harness.exe` | 244,481,512 | – | Hangzhou DeepSeek AI Co., Ltd. (GlobalSign EV) | Valid | `df4e91fd…` |
| `…\Programs\Antigravity\resources\app.asar` | 4,526,397 | – | (Google Antigravity, asar only) | – | – |

app.asar copies: `F:\Qoder\resources\app.asar` (141,352,046), `Qoder CN\resources\app.asar` (196,831,317), `F:\Deepharm\resources\app.asar` (121,348,951), Antigravity (4,526,397).
`F:\Qoder IDE` is an **unpacked** installation: `resources\app\` (5,346 files / 524,785,049 B).

## 10.2 The source of the k:\qqds dump PROVEN → `F:\Qoder IDE\Qoder IDE.exe`

| Section | Real PE (VA/VSIZE) | Our file | Result |
|---|---|---|---|
| `.text` | 0x1000 / 0x0B0B6B97 | 185,297,815 B | **exact** |
| `.rdata` | **0x0B0B8000** / 0x027A72F0 | 41,579,248 B | **exact** (§2 guess was correct) |
| `.data` | **0xD860000** / VSIZE 0x3382CC (raw 0x1C8C00) | 1,870,848 B | **exact** (GS cookie evidence confirmed) |
| `.pdata` | 0x0DB99000 / 0x524F58 | 5,394,264 B | exact |
| `CPADinfo` `LZMADEC` `malloc_h` `prot` `_RDATA` `.rodata` `.fptable` `.tls` | real sections | same sizes | **F-06 resolved: the names are not made up** |
| `.rsrc` | 0x0E0C8000 / 0x2E5E0 | missing from the dump (35 B PADDING) | the dumper did not write `.rsrc` |
| `.reloc` | 0x0E0F7000 | 0x11B374 | exact |

- Manifest (`.rsrc` → RT_MANIFEST 1033): `requestedExecutionLevel level="asInvoker" uiAccess="false"`, Common-Controls 6.0, supportedOS Win7→Win10, `maxversiontested 10.0.18362.0` → **no elevation (UAC)**.
- Signature: **Valid**, timestamp signer `Globalsign R45 TSA for CodeSign 202510`.
- `resources\app\build-manifest.json`: **Qoder 1.39.1**, commit `f0f54cd57e70…`, **electronVersion 42.11.18**, `buildTime 2026-11-06T11:08:16Z` → same day as the certificate timestamp (11:16:18Z), 8 minutes later.
- `product.json`: `applicationName=qoder`, `dataFolderName=.qoder`, `urlProtocol=qoder`, `win32AppUserModelId=AlibabaCloud.Qoder`, built-in ext: `aicoding.aicoding-agent` / `-deeplink` / `-integration`.

> Note: This conclusively establishes that `k:\qqds` is a section-dump of the body (the electron.exe shell) of **Qoder IDE 1.39.1**. The earlier "stock Electron" interpretation was correct: all of the AI code is inside `resources\app` and `app.asar`.

## 10.3 app.asar (141 MB) structure and extraction

- ASAR header: **4,658 entries** (39 of them `unpacked`), packed data **140,129,786 B**, JSON header 1,222,248 B
- Extracted: **4,619 files** → `k:\qqds\sonuc\qoder_kaynak` (`out\`, `node_modules\`, `package.json`)
- Largest files: `out/renderer/assets/index-nRmb_3VI.js` 20.78 MB · `out/main/index.js` **12.23 MB** · `node_modules/aoq-electron-sdk/.../AoqClientSdk.dll` 14.68 MB · `@napi-rs/canvas` skia `.node` 27.29 MB · `@img/sharp` `libvips-42.dll` 19.11 MB

## 10.4 AI endpoints — environment table (`out/main/index.js` @0x0355900–0x03562xx)

```
prod : website/auth/collaboration = https://qoder.com
       openApi / market / cloudAutomation = https://openapi.qoder.sh
       inferBaseUrl  = https://api2.qoder.sh      <-- MODEL INFERENCE
       telemetryBaseUrl = https://api2.qoder.sh
       feedbackBaseUrl  = https://center.qoder.sh
test : auth = https://test.qoder.ai ; openApi = test-openapi.qoder.sh ;
       infer = https://test-api2.qoder.sh ; telemetry = https://test-ops2.qoder.sh
CN   : openapi.qoder.com.cn , gateway.qoder.com.cn/algo/ , api.qoder.com/api/v1/cloud ,
       download.qoder.com.cn
other: docs.qoder.com · mobile.qoder.com/mobile/download · qoder.com/agents ·
       download.qoder.com/qoder-app/releases/remote-runtime ·
       bailian.console.aliyun.com · modelstudio.console.aliyun.com ·
       it-software.alibaba-inc.com/open/package/publish (softId 3505003)
RUM  : https://btardsb9ml-default-sea.rum.aliyuncs.com/rum/web/v2?workspace=
       default-cms-1199814959048061-ap-southeast-1   (Alibaba ARMS RUM telemetry)
```

## 10.5 Which AI receives the requests? (evidenced)

- **Model protocols:** `protocols: ["openai","openai-responses","anthropic"]`, object type `type:"openai-compatible"`, `authType = anthropic ? "api-key" : "bearer"`, labels `"OpenAI Compatible"` / `"Anthropic Compatible"`, `configurationKind:"custom-endpoint"` (15), **BYOK** 172 hits, `supportsLoopbackHttp:!0` (localhost/private endpoint), `supportsLocalValidation`.
- **Actual traffic target:** Qoder's own gateway → `inferBaseUrl = https://api2.qoder.sh`; region/endpoint discovery `/algo/api/v1/version`, `/algo/api/v2/service/region/endpoints`; in CN `gateway.qoder.com.cn/algo/`.
- **Not found:** `gemini`, `deepseek`, `dashscope`, `chat/completions`, `/v1/messages` → 0. `claude` appears only as a **plugin compatibility** reference (`anthropics/skills`, `.claude-plugin`).
- **Model names are not embedded:** the requests are dynamic via `providerId` + `modelKey` (104); the model list comes from the server → the current model lineup is not fixed in this file.

## 10.6 Critical HTTP headers / API paths / env

- Headers: `X-Qoder-Remote-Api-Version: 2`, `X-Qoder-Remote-Protocol-Version`, `X-Qoder-Remote-Device-Identity-Version: 1`, `X-Qoder-MCP-Error-Code`, `X-Qoder-Voice-Protocol`, `X-Qoder-Voiceprint-Injection`, `X-Asr-Session-Id`, `X-IDE-Platform: app`, `Cosy-ClientType`, `User-Agent: Qoder`, `X-Api-Key` (MCP router), `Authorization: Bearer`.
- Paths: `/algo/api/v1/version`, `/algo/api/v2/service/region/endpoints`, `/api/v1/remote/qoder/...`, `/api/v1/cloud`, `/oauth/callback`, **40+ `/api/v1/collaboration/**` REST paths** (projects, discussions, issues, members, agent-profiles, agent-executions, invocation-policy, `files/{fileId}/download-authorizations`).
- **168 `QODER_*` env variables**: `QODER_AUTH_BASE_URL`, `QODER_AUTH_CLIENT_ID`, `QODER_AUTH_REDIRECT_URI`, `QODER_AUTH_DIRECT_DEVICE_FLOW`, `QODER_CONFIG_DIR`, `QODER_CLI_*`, `QODER_E2E*`, `QODER_DESKTOP_UPDATE_TEST`, `QODER_APP_PLUGIN_ALLOW_UNVERIFIED`…
- Feature flag header: `x-qoder-beta: session-agent-patch-2026-07-21`.

## 10.7 Agent / MCP / plugin surface

- `@modelcontextprotocol/client` + `/server`, `createSdkMcpServer`, SSE transport, `mcp-router.json`, MCP OAuth flow (`/oauth/callback`), IPC channels `mcp:server-authorize|retry|cancel|clear-authorization`.
- Plugin roots `[".qoder-plugin", ".claude-plugin"]`; skill sources `www.skills.sh` (18), `anthropics/skills` (frontend-design), `alirezarezvani/claude-skills` (ux-researcher-designer) → prompt/template injection comes from this content.
- Multi-agent collaboration API (agent-profiles/agent-executions/invocation-policy) = between local agents and server-side agent execution.

## 10.8 New findings

| ID | Finding | Class | CWE | CVSS | Status |
|---|---|---|---|---|---|
| F-10 | Dump source confirmed: Qoder IDE.exe 1.39.1 (signature Valid, timestamp 2026-11-06) | Origin | – | – | **Evidenced** |
| F-11 | BYOK/`custom-endpoint`: user API key + **loopback http** endpoint allowed (`supportsLoopbackHttp:true`) → risk of the key going to a local/remote endpoint over plain HTTP | Credentials | CWE-319 / CWE-522 | 4.2–5.9 | **Conditional** |
| F-12 | MCP servers + plugins run third-party tools (`X-Api-Key`, OAuth) → an untrusted MCP server = a command/tool injection surface | Injection | CWE-77 / CWE-94 | 6.5–7.2 | **Conditional** |
| F-13 | Telemetry + RUM go to Alibaba ARMS (CN/SEA region); `telemetryBaseUrl` in prod is api2.qoder.sh | Data flow | CWE-359 | 3.1 | **Evidenced** |
| F-14 | **Test environment URLs** inside the prod bundle (`test.qoder.ai`, `test-openapi/test-api2/test-ops2.qoder.sh`) and test flags (`QODER_E2E*`, `QODER_DESKTOP_UPDATE_TEST`) | Configuration | CWE-489 | 2.0 | **Evidenced** |
| F-15 | `.qoder-plugin` + `.claude-plugin` + `www.skills.sh` content is loaded as prompts → supply-chain/prompt injection | Supply chain | CWE-829 | 5.0 | **Conditional** |

## 10.9 Reproducibility

```
python sonuc\tools\s9_asar.py      # ASAR header index + keyword scan
python sonuc\tools\s10_extract.py  # app.asar -> sonuc\qoder_kaynak (4,619 files)
python sonuc\tools\s11_urlscan.py  # URL/host extraction  -> raw\s11_urls.txt
python sonuc\tools\s13_models.py   # model/protocol/header counters -> raw\s13_models.txt
```
Raw evidence: `raw\s9_asar_qoder043.json` (4,658 entries), `raw\s11_urls.txt`, `raw\s12_env.txt` (env block), `raw\s13_models.txt`.

---

# 11) LIVE SESSION — real traffic with `api2.qoder.sh` (2026-11-08)

> Tool: `sonuc\tools\qoder_api.py` (no dependencies, the token is masked, never written in plain).

## 11.1 Network / infrastructure

```
api2.qoder.sh  ->  CNAME ga-bp1giuo8szw4jzbd1bjf4.aliyunga0019.com
                ->  8.223.13.163  /  47.57.188.188   (Alibaba Cloud Global Accelerator)
reverse proxy  :  Envoy  (x-envoy-upstream-service-time, ga-request-id)
backend        :  Spring Boot  ({"timestamp":...,"status":404,"error":"Not Found","path":...})
WAF/monitoring :  acw_tc cookie, x-request-id
```

## 11.2 Working endpoints that REQUIRE NO auth (200)

| Request | Result |
|---|---|
| `GET https://api2.qoder.sh/algo/api/v1/ping` | **200** `pong` |
| `GET https://openapi.qoder.sh/algo/api/v1/ping` | **200** `pong` |
| `GET https://api2.qoder.sh/algo/api/v2/service/region/endpoints` | **200** (topology below) |

```json
{"writeUrls":["https://api2.qoder.sh"],"readUrls":["https://api2.qoder.sh"],
 "centerNodes":["https://center.qoder.sh"],
 "dataNodeMap":{"codebase":["https://repo1.qoder.sh","https://repo2.qoder.sh"],
                 "remote_agent":["https://qts1.qoder.sh","https://qts2.qoder.sh","https://qts3.qoder.sh"]},
 "inferNodes":["https://api3.qoder.sh","https://api2.qoder.sh","https://api1.qoder.sh"]}
```

> This endpoint **requires no auth** and returns the entire internal topology: 3 inference nodes (api1/2/3), 2 codebase repositories (repo1/2), 3 remote-agent nodes (qts1/2/3), center. A serious information-disclosure surface.

## 11.3 Auth scheme (evidenced error envelopes)

| Request | Status | Body |
|---|---|---|
| `GET /api/v1/userinfo` (no token) | 401 | `{"code":"TOKEN_INVALID","message":"missing authorization token"}` |
| `GET /api/v1/userinfo` (invalid bearer) | 401 | `{"code":"TOKEN_INVALID","message":"invalid token"}` |
| `POST /api/v1/deviceToken/refresh` | 400 | `{"errorCode":"DeviceRefreshTokenRequired","errorMessage":"refresh_token is required"}` |
| `POST /api/v1/jobToken/exchange` | 400 | `{"errorCode":"BadRequest"}` |
| `POST /algo/api/v2/service/realtime-voice/aoq/sessions` | **403** | (endpoint exists, requires authorization) |
| `GET  /algo/api/v2/service/ws/asr` | **400** | (endpoint exists — expects a WebSocket ASR upgrade) |
| `GET  /algo/api/v2/user/plan` | **403** | (endpoint exists) |
| `POST /algo/api/v1/chat\|completions\|messages\|infer...` | 404 | there is **no** plain REST chat path |

## 11.4 Where does the model traffic flow?

- There is **no** plain `chat/completions` path (all 404). Code evidence: the requests go through `https://openapi.qoder.sh` + **`/api/v1/remote${path}`** with `Accept: text/event-stream` (SSE) and `Authorization: Bearer <token>` + `X-Qoder-Remote-Api-Version: 2`.
- Voice: `/api/v2/service/ws/asr` (WS) and `/api/v2/service/realtime-voice/aoq/sessions`.
- Codebase indexing: `repo1/repo2.qoder.sh`; remote agent: `qts1..3.qoder.sh`.

## 11.5 Token situation (important)

- `~/.qoder/state.json` → `{"lastLoginMethod":"job_token"}`; flow `/api/v1/jobToken/exchange` → `/api/v1/me/jobToken` → `/api/v1/jobToken/refresh`.
- `~/.qoder/.auth` contains only `[REDACTED]`; the actual bearer lives in `%APPDATA%\Qoder\User\globalStorage\state.vscdb` under the **`secret://aicoding.auth.*`** keys and is **encrypted with DPAPI/safeStorage** (plain JWT scan: 0 results).
- For this reason, a live model call requires the token to be **provided by the user**. The client supports 3 ways: `--token`, `%QODER_TOKEN%`, `sonuc\qoder_token.txt` (masked in the output).

## 11.6 Usage (when a token is provided)

```powershell
cd k:\qqds
python sonuc\tools\qoder_api.py ping          # 200 pong  (no token needed)
python sonuc\tools\qoder_api.py regions       # topology  (no token needed)
python sonuc\tools\qoder_api.py probe         # 401/403/404 matrix
$env:QODER_TOKEN="<TOKEN_HERE>"
python sonuc\tools\qoder_api.py me            # /api/v1/userinfo
python sonuc\tools\qoder_api.py plan          # /api/v2/user/plan
python sonuc\tools\qoder_api.py usage         # /api/v2/quota/usage + /sash/api/v2/me/usage
python sonuc\tools\qoder_api.py mcp           # /apphub/api/v1/me/mcp-servers
python sonuc\tools\qoder_api.py raw GET /api/v1/remote/environments --host openapi
```

## 11.7 New findings

| ID | Finding | Class | CWE | CVSS | Status |
|---|---|---|---|---|---|
| F-16 | `/algo/api/v2/service/region/endpoints` returns the **unauthenticated** internal topology (infer/repo/qts node list) | Information disclosure | CWE-306 / CWE-200 | 5.3 | **Evidenced (live)** |
| F-17 | Endpoints are separated by `401 TOKEN_INVALID` / `403`; the error bodies confirm server/route existence (enumeration convenience) | Information disclosure | CWE-203 | 3.7 | **Evidenced** |
| F-18 | The bearer token is stored DPAPI-encrypted in the IDE (good); however the `machineToken` is **plain text** inside `umid-cache.json` | Credentials | CWE-312 | 4.0 | **Evidenced** |

> Note: No credentials were collected/decrypted in this session; only unauthenticated endpoints and error envelopes were read.
---

# 12) TOPOLOGY + "which AIs?" — deep API hunt (live + code)

## 12.1 Service topology (live `region/endpoints` + code)

```
                        ┌──────────────────────────────────────────────┐
   qoder.com (auth/web) │  OAuth device-flow (PKCE S256, nonce, [REDACTED])
                        │  /device/selectAccounts , /api/v1/deviceToken/poll
                        └───────────────┬──────────────────────────────┘
                                        │ bearer + job_token
   openapi.qoder.sh  ◄──────────────────┴─────────►  api1/2/3.qoder.sh  (INFER)
   (openApiBaseUrl, /api/v1/remote*, SSE)            (model list + inference)
        │                                                   │
        │                                                   ├─ repo1.qoder.sh / repo2.qoder.sh   (codebase index)
        ├── center.qoder.sh  (telemetry/feedback/center)     └─ qts1/2/3.qoder.sh               (remote agent)
        │
        ├── apphub/api/v1  (MCP servers, sites)
        └── sash/api/v1-2  (usage, credits, organizations)
```

- `api2.qoder.sh` → CNAME `ga-bp1giuo8szw4jzbd1bjf4.aliyunga0019.com` → **8.223.13.163 / 47.57.188.188** (Alibaba Cloud Global Accelerator) → Envoy → Spring Boot. `openapi.qoder.sh` → GA `cn-hongkong` (`GA-AP` header).
- The CN installation (Qoder CN) is separate: `gateway.qoder.com.cn/algo/`, `openapi.qoder.com.cn`, `api.qoder.com/api/v1/cloud`.

## 12.2 API endpoints found (code + live verification)

| Endpoint | Method | Status | Note |
|---|---|---|---|
| `/algo/api/v1/ping` | GET | **200** | unauthenticated, `pong` |
| `/algo/api/v2/service/region/endpoints` | GET | **200** | unauthenticated — full node list |
| `/algo/api/v3/service/region/endpoints`, `/algo/api/v5/service/region/endpoints` | GET | code | newer versions |
| **`/algo/api/v2/model/list?Encode=1`** | GET | **403 `{"code":"101","message":"Signature invalid"}`** | **MODEL CATALOG** — requires a signature |
| `/algo/api/v2/model/list?Encode=1&outerProviders=…` | GET | code | BYOK/external-provider filter |
| `/algo/api/v2/service/ws/asr` | WS/GET | 400 (exists) | real-time voice→text |
| `/algo/api/v2/service/realtime-voice/aoq/sessions` | POST | 403 (exists) | real-time voice session (AOQ SDK) |
| `/algo/api/v2/user/plan` | GET | 403 (exists) | plan/quota |
| `/api/v1/userinfo`, `/api/v2/user/plan`, `/api/v2/quota/usage`, `/api/v1/me/data-policy` | GET | 401 | openapi; `TOKEN_INVALID` |
| `/api/v1/deviceToken/poll?nonce&verifier&challenge_method` | GET | code | device-flow completion |
| `/api/v1/deviceToken/refresh` | POST | 400 `DeviceRefreshTokenRequired` | refresh_token |
| `/api/v1/jobToken/exchange`, `/api/v1/jobToken/refresh`, `/api/v1/me/jobToken` | POST/GET | 400/code | `lastLoginMethod: job_token` |
| `/api/v1/remote${path}` (SSE) | GET/POST | code | **the model stream goes through here** (`Accept: text/event-stream`) |
| `/api/v1/tracking` | POST | code | `withSignature("sign")` |
| `/api/v1/collaboration/**` (40+) | REST | code | team/agent collaboration |
| `/apphub/api/v1/me/mcp-servers`, `/sash/api/v1-2/**` | GET | 401 | MCP + usage/quota |

## 12.3 Request signing (why 403?)

SDK (`@qoder-ai/qoder-agent-sdk/dist/_worker/qoder-worker-runtime.obf.mjs`, 33 MB obfuscated):

```js
class AuthManager { constructor(secretKey){this.secretKey=secretKey}
  generateSignature(payload){                       // HMAC-SHA256
    const key = Buffer.from(this.secretKey,'hex');
    return crypto.createHmac('sha256', key).update(payload,'utf8').digest('hex');
  } }
```

- `withSignature("auth")` → signature with the bearer/session key; `withSignature("sign")` → with a separate "sign" key.
- The signing key **comes from the server within the session** (not embedded in the binary) → a signature cannot be produced without a token, which is why `model/list` returns 403. The key is a hex-encoded 32-byte HMAC key.

## 12.4 Where is the model catalog?

- Server: `GET {infer}/algo/api/v2/model/list?Encode=1` (signed+token).
- Local cache: `~/.qoder/.models/<uid>/catalog-v7` (90,220 B) and `catalog-v6` (93,508 B) — the content is **encrypted**: base64 → magic header `QMC\x01` (0x51 0x4D 0x43 0x01), body AES.
- `~/.qoder/.models/default` → `{"key":"auto","uid":"…"}` → the default model is **"auto"** (routing happens on the server).
- External provider (BYOK) catalog: `~/.qoder/.models/<uid>/external-providers/catalog-v1-<sha256[0:24]>`.

## 12.5 "Which AIs can we talk to?" — current state of evidence

| Layer | Evidence |
|---|---|
| Protocol | `openai`, `openai-responses`, `anthropic` (BYOK/custom-endpoint) — code |
| Default | `key: "auto"` → Qoder's own router (`inferNodes` api1/2/3) — code + cache |
| Model names | **only in the server catalog**; the local copy is encrypted → cannot be listed without a token |
| Provider traces | `anthropics/skills`, `.claude-plugin` (compatibility), Alibaba Bailian/ModelStudio console links |
| Voice | `/api/v2/service/ws/asr` + `realtime-voice/aoq/sessions` (local/remote ASR) |

> So technically, the answer to the "which models" question is in the **`/api/v2/model/list`** output. The moment a token + signing key is provided, `qoder_api.py` will pull this list and add it to the report.

## 12.6 New findings

| ID | Finding | Class | CWE | CVSS | Status |
|---|---|---|---|---|---|
| F-19 | The model catalog endpoint (`/api/v2/model/list`) is protected only by a **signature**; signature = HMAC-SHA256(session key, canonical request) | Authentication | CWE-306 | 5.0 | **Evidenced** |
| F-20 | The catalog cache `~/.qoder/.models/*/catalog-v*` is encrypted but has a **magic header + fixed structure** (QMC\x01) → version/format fingerprint | Cryptography | CWE-311 | 2.5 | **Evidenced** |
| F-21 | Default model `auto`; model selection is server-side → no client-side model pinning (supply-chain/testability risk) | Configuration | CWE-1059 | 2.0 | **Evidenced** |

---

# 13) LIVE ACCESS ACHIEVED — the real model catalog (2026-11-08)

## 13.1 How the token was obtained (with user consent, the value was not written)

1. `%APPDATA%\Qoder\Local State` → `os_crypt.encrypted_key` (prefixed with the `DPAPI` marker)
2. `CryptUnprotectData` (CurrentUser) → **32-byte AES key**
3. `state.vscdb` → `secret::aicoding.auth.userInfo` = `{type:'Buffer'}` → `v10` + nonce(12) + AES-256-GCM
4. Decrypted → `{id:[REDACTED], token:"[REDACTED]"(27), refreshToken:"[REDACTED]"(28), expireTime, name, email, userType:"personal_standard", featureSwitches.allow_byok:0, …}`
5. This token **worked directly** (the calls below returned 200).

> The token is in the file `sonuc\qoder_token.txt` (masked, not written to the report). It must be deleted when the work is done.

## 13.2 Authenticated live responses (all 200)

| Call | Result (summary) |
|---|---|
| `GET openapi/api/v1/userinfo` | `id=[REDACTED]`, `source=sso.google`, `created_at=2025-12-03`, PII **redacted** |
| `GET openapi/api/v2/user/plan` | `user_type=personal_standard`, `plan_tier_name=**Free**`, `wiki=false, quest=true, code_review=false` |
| `GET openapi/api/v2/quota/usage` | `addOnQuota: total=900, used=455, remaining=445 (0.51%)` |
| `GET openapi/sash/api/v2/me/usage` | same quota, `displayMode=qoder` |
| `GET openapi/apphub/api/v1/me/mcp-servers` | `{"servers":[]}` |
| `GET openapi/api/v1/remote/environments` | **200 — model catalog (below)** |
| `GET openapi/api/v1/remote/sessions` | **200** — 7 cloud sessions (`session_context.model`, `permission_mode`) |
| `GET api2/algo/api/v2/model/list?Encode=1` | 403 `Signature invalid` (signature required) |

## 13.3 **Which AIs? — live catalog (12 models, env `Default`)**

| modelId | Display name | Price | Default | New | Capability |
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

Provider distribution: **Alibaba Qwen (2)**, **Moonshot Kimi (2)**, **Zhipu GLM (2)**, **DeepSeek (2)**, **MiniMax (1)** + **3 named routers** (`auto/ultimate/efficient`). `source=system` ⇒ all billed through the Qoder account; BYOK (`allow_byok=0`) is disabled on this account.

## 13.4 Sessions (remote agent)

`/api/v1/remote/sessions` → 7 records; example fields: `session_id=qs_…`, `session_status=idle`, `execution_type=cloud`, `session_context={model: qfmodel|qmodel_38max, work_mode: general, permission_mode: auto}`, `origin=android`, `environment_id=env_…`.

## 13.5 New findings

| ID | Finding | Class | CWE | CVSS | Status |
|---|---|---|---|---|---|
| F-22 | The `dt-…` bearer token is **27 characters**, long-lived, and not bound to a device/process → any process in the same user session can reuse it (replay) | Authentication | CWE-522 / CWE-294 | 5.5 | **Evidenced (live)** |
| F-23 | `/api/v1/remote/environments` gives the token owner the **model catalog + price factors + quota**; `/remote/sessions` leaks session titles/origin | Information disclosure | CWE-200 | 4.3 | **Evidenced (live)** |
| F-24 | The model catalog can be fetched from two separate places (unsigned `remote/environments` vs signed `model/list`) → signature enforcement is **inconsistent** | Authorization | CWE-863 | 5.0 | **Evidenced** |
| F-25 | The token is protected with `v10` + DPAPI (good) but tied to the machine user; malware running as the same user can decrypt it in one step | Credentials | CWE-522 | 4.4 | **Evidenced** |

## 13.6 Reproducibility

```
python sonuc\tools\s21_decrypt_store.py   # DPAPI + AES-256-GCM -> token (masked)
python sonuc\tools\qoder_api.py me|plan|usage|mcp   # authenticated calls
python sonuc\tools\s23_live_models.py     # live model catalog -> raw\s23_live_models.json/.txt
```

> **PRIVACY:** The token and PII values in this section were not written to the report; they exist only in the local files under `raw/`. The token file (`sonuc\qoder_token.txt`) must be deleted when the work is done.

---

```
################################################################################
#                                                                              #
#   ★ ★ ★   S P E C I A L   A R E A  —  C R E D I T / Q U O T A   I N T E G R I T Y   ★ ★ ★   #
#                                                                              #
#   Subject : credit limit manipulation (credit / quota manipulation)          #
#   Date    : 2026-11-08   Method : static + live but NON-DESTRUCTIVE tests    #
#   Result  : NO PROVEN VULNERABILITY  (billing is server-side)                #
#                                                                              #
################################################################################
```

# 14) ★ CREDIT LIMIT MANIPULATION — special investigation

## 14.0 Executive summary (single paragraph)

All credit fields such as `priceFactor`, `totalUsagePercentage`, `addOnQuota`, `isQuotaExceeded` come **read-only from the server**; the client never sends any credit amount/spend anywhere (`reportUsage`, `consumeCredit`, `deduct`, `chargeUser` → **0 hits** in the 33 MB SDK). Identity is determined solely by `Authorization: Bearer dt-…`; parameters like `?userId=`, `?plan=`, `?tier=` and the `X-User-Id` / `X-Qoder-User-Id` headers are **completely ignored**. Consequently, **no proven vulnerability of the form "changing/bypassing the credit limit" was found**. Below are the tested items (including negative results) and 3 residual risks that are **conditional / require authorized verification**.

## 14.1 Trust boundary table (evidenced)

| Layer | Who determines it? | Evidence | Result |
|---|---|---|---|
| Credit balance / usage | **Server** | `GET /api/v2/quota/usage` → `addOnQuota.total=900, used=455` | Client only displays |
| `priceFactor` (0.04x–1.0x) | **Server** | `remote/environments.metadata.available_models[].priceFactor` | Client only labels |
| Plan / tier | **Server** | `?plan=highest&tier=ultimate` → still `plan_tier_name: Free` | Parameter injection ineffective |
| Identity | **Token** | `?userId=<fake>` → still returns one's own `userId` | No IDOR/param spoof |
| Header spoof | – | `X-User-Id`, `X-Qoder-User-Id` → ignored | Ineffective |
| Spend write | **None** | `reportUsage/consumeCredit/deduct/chargeUser` = 0 | The client cannot bill |
| Quota gate | Server + client fallback | `isQuotaExceeded = server ?? (totalUsagePercentage>=100)` | Only a **UI** gate |
| HTTP methods | Server | `OPTIONS` → 404 (no Allow) | No write surface visible |

## 14.2 Live tests and their results (non-destructive)

```
GET /api/v2/quota/usage                          -> 200  addOnQuota 900/455 (baseline)
GET /api/v2/quota/usage?userId=<fake-uuid>       -> 200  SAME values      (parameter ignored)
GET /api/v2/user/plan?plan=highest&tier=ultimate -> 200  plan_tier_name=Free (parameter ignored)
GET /api/v2/quota/usage  + X-User-Id/X-Qoder-User-Id -> 200 SAME values   (headers ignored)
OPTIONS /api/v2/quota/usage|user/plan|credits-summary|campaigns -> 404 (no Allow header)
POST /algo/api/v1/chat/completions (api2)        -> 404  (no plain REST inference path)
GET  /algo/api/v2/model/list?Encode=1 (api2)     -> 403  Signature invalid (signature = server-side)
```

> Note: **No write/delete/spend operation was performed** in these tests; only GET/OPTIONS and parameter/header variations were tried. Creating sessions/credits with POST was **deliberately not attempted** (billable operation).

## 14.3 Conditional residual risks (unverified — require authorized testing)

| ID | Scenario | Why suspicious | CWE | CVSS (est.) | Status |
|---|---|---|---|---|---|
| **C-01** | Opening a session via `POST /api/v1/remote/sessions` and running an agent **without quota deduction** | Session creation requires no signature (bearer is enough); whether quota is enforced on this endpoint is unknown | CWE-863 / CWE-770 | 5.5–7.5 | **UNVERIFIED** |
| **C-02** | The client sending the `credits_budget` / `credits_used` fields in the `goal` schema | These fields exist in the schema (`credits_budget` optional, `credits_used` optional); if the server accepts them as *client-reported*, the goal budget can be manipulated | CWE-602 | 4.0–6.0 | **UNVERIFIED** |
| **C-03** | Since `/api/v1/remote/environments` is **unsigned**, altering the `priceFactor`/`available_models` response via MITM/local proxy | Visual price deception + steering the user to an expensive model; **does not change billing** | CWE-345 | 3.0 | **Theoretical** |

Additional observation (not a vulnerability, configuration): `addOnQuota.expiresAt = 253402214400000` → **31.12.9999** (non-expiring add-on credit); `userQuota.total = 0` while `addOnQuota.total = 900`. This shows credit is defined as an "add-on package", not a "plan".

## 14.4 Verification plan (if authorized — NEVER on a prod account)

1. Open a **test tenant** (separate account, zero credit).
2. Start a single-turn session via `POST /api/v1/remote/environments/{id}/sessions`; `GET /api/v2/quota/usage` before/after.
3. If the delta is `0` → **C-01 confirmed** (quota not enforced) → "High" in the report.
4. If the delta is >0 → C-01 closes; log the delta as evidence.
5. For C-02, create a goal, send `credits_budget` as `null`/`0` and observe whether the server uses its own accounting.
6. All steps one-shot, logged, rate-limit compliant; **never with an account belonging to a third party**.

## 14.5 Recommendations (defense side)

- Remove the `isQuotaExceeded` **fallback**; leave the decision solely to the server field (fail-closed).
- Subject `remote/environments` and `remote/sessions` to **signature verification** like `model/list` (F-24).
- Do not accept `goal.credits_budget/credits_used` from the client; compute server-side.
- Apply **atomic quota reservation** (reserve → commit/rollback) at session opening.
- Clarify the method restriction on credit/plan endpoints with an `Allow` header and `405`; do not return 404 for `OPTIONS`.

> **Legal/ethical note:** The C-01/C-02 tests would cause billable operations; they **must not be run** without written authorization from Qoder (bug-bounty scope). This report contains only static evidence + non-destructive read tests.

---

## 14.6 C-01 LIVE TEST — result (with user approval, one shot, cleaned up)

**Timestamp:** 2026-11-07T23:51:27Z · **Account:** the user's own account (authorized)

### Steps performed and evidence

| # | Request | Response | Comment |
|---|---|---|---|
| 1 | `POST /api/v1/remote/sessions` — **no token**, `{}` | **401** | Identity required |
| 2 | `POST …/sessions` — token, `{}` | **400 `MissingSessionTarget`** ("employee_id or environment_id is required") | Endpoint **reached** with bearer, HMAC signature **not requested** |
| 3 | `POST …/sessions` — token, fake `origin` | **400 `InvalidOrigin`** ("origin is not enabled") | Enum validation exists (good) |
| 4 | `POST …/sessions` — token, real `environment_id` | **201 Created** — `qs_[REDACTED]`, `session_status=init`, `execution_type=cloud`, `employee_type=waker`, `origin=unknown` | **An unsigned session opens** |
| 5 | `GET /api/v2/quota/usage` (before/after) | `used 457.0 → 458.0` | ±1 credit; **opening the session itself did not deduct credit** (the delta is mixed with normal IDE usage in the same window) |
| 6 | `GET /api/v1/remote/environments` | `session_count: 7 → 8` | The session was really created |
| 7 | `DELETE /api/v1/remote/sessions/{id}` | **204 No Content** | Cleanup successful |
| 8 | `GET …/sessions?limit=100` + env | no `c01-probe`, `session_count: 7` | No residue left |

### Result

- **F-26 — PROVEN (live):** `POST/DELETE /api/v1/remote/sessions` works with **bearer only**; `model/list` requires an HMAC signature. There are **two different authorization levels** within the same product (CWE-863, CVSS 4.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L`). Impact: any process that steals the token can **open and delete cloud agent sessions** without the HMAC key (resource consumption / session inflation / trace confusion).
- **C-01 (quota bypass) — NOT PROVEN:** Opening a session alone does not deduct credit; the actual consumption occurs **when a turn is executed**, on the server. Triggering a turn requires the worker protocol (WS/SSE, `worker_jwt`) and is billable, so **this test was not performed**. Therefore the claim "running an agent without quota deduction" remains **unproven**; a server-side reserve→commit mechanism must be assumed and verified with a test tenant.
- **New observation (F-27):** The session target can be `environment_id` **or** `employee_id` — the "employee" (agent persona) targeting parameter is exposed; the authorization matrix should be examined separately (informational, CVSS 2.0).

> Total cost: **0 measurable credit** (the session was only created in `init` state and deleted, no turn was run).

---

## 14.7 F-27 DEEP DIVE — `employee_id` targeting / IDOR test

**Goal:** can another user's agent (employee) be targeted by giving `employee_id` instead of `environment_id` as the session target?

### Static finding

- The `employee_id` / `employees` strings are **absent from every client build**: `@qoder-ai/qoder-agent-sdk` (33 MB, 0 hits), `Qoder IDE 1.39.1 resources` (0 hits), **Qoder CN** (0 hits).
- So `employee` is a **server-side concept** (probably the web/agents product); the desktop client never sends this field. The only clue is the `POST /remote/sessions` error: *"employee_id or environment_id is required"*.

### Live tests (all reversible / create no data)

| # | Request | Response | Comment |
|---|---|---|---|
| 1 | `POST /remote/sessions {employee_id: <random uuid4>}` | **404 `NotFound`** — "generated: employee not found" | Non-existent ID rejected |
| 2 | `POST /remote/sessions {employee_id: "emp_test"}` | **404 `NotFound`** — **the same** message | No format validation, but **no error oracle either** |
| 3 | `GET /api/v1/remote/employees` | **200**, `Content-Length: 0` | Empty/stub; no data leaked |
| 4 | `GET /remote/employees?limit=50&offset=0` / `?type=cloud…` | **200**, empty | Parameters ineffective |
| 5 | `POST /remote/employees {}` | **200**, empty | Stub — *silent success* (should have been 405/400) |
| 6 | `GET /remote/employees/<fake>` | **404** (generic `NotFound`) | Uniform error |
| 7 | `GET /remote/employees` (no token) | 401 (indirect) | Identity required |
| 8 | Final session-list check | no `c01-probe` / `e-probe` | No residue |

### Result

- **IDOR NOT PROVEN.** The response for a non-existent `employee_id` is a **uniform 404**; there is no distinction between "exists but no permission" and "does not exist" → no enumeration oracle (CWE-639 risk is low).
- Testing with **another user's valid `employee_id` was not done and must not be done** (authorization boundary). For this reason, "targeting another user's agent" remains **conditional/open-ended**: the server-side ownership check (owner_id == token.sub) **must be verified separately**.
- The `remote/employees` endpoints look like **stubs** (200 + empty body, including POST) → no information disclosure **observed**; however, "returning 200 while doing nothing" is an API hygiene issue (F-28, Info).
- The surviving core finding: **F-26** (session open/delete does not require a signature).

| ID | Finding | CWE | CVSS | Status |
|---|---|---|---|---|
| F-27 | The `employee_id` session targeting parameter is absent from the client, present on the server; uniform 404 error → no oracle | CWE-639 | 2.0 (downgraded) | **Tested — IDOR not proven** |
| F-28 | `POST/GET /api/v1/remote/employees` stub: **200 + empty body** for meaningless requests (instead of 405/400) | CWE-754 | 1.5 | **Evidenced** |
---

# 15) IP FILE — `8.223.13.163` / `47.57.188.188` (excessive detail)

## 15.1 Identity / ownership

| Field | 8.223.13.163 | 47.57.188.188 |
|---|---|---|
| DNS source | `api2.qoder.sh` CNAME `ga-bp1giuo8szw4jzbd1bjf4.aliyunga0019.com` | same CNAME (second A record) |
| ASN / Org | **AS45102 — Alibaba (US) Technology Co., Ltd.** | **AS45102** (same) |
| Geo | Hong Kong, HK (22.2783, 114.1747) — *ipinfo.io, 2026-11-08* | Hong Kong, HK (same location) |
| reverse DNS (PTR) | **none** | **none** |
| Access pattern | Alibaba Cloud **Global Accelerator (GA)** → Envoy → application | same |
| Role | member of `inferNodes` (model inference + catalog) | same (2nd member of the pool) |

**Evidence:** `Resolve-DnsName` (A/CNAME records), ipinfo.io JSON (external source), live TLS + HTTP tests.

## 15.2 TLS fingerprint (with and without SNI)

| Test | 8.223.13.163 | 47.57.188.188 |
|---|---|---|
| SNI=`api2.qoder.sh` | TLS **1.2** (negotiated) | TLS **1.2** |
| Certificate CN | `*.qoder.sh` | `*.qoder.sh` |
| SAN | `*.qoder.sh`, `qoder.sh` | same |
| Issuer | `GeoTrust TLS RSA CA G1` (DigiCert Inc, US) | same |
| Validity | 2026-09-09 → **2027-03-27** | same |
| **no SNI** | **the same certificate** (default) | **the same certificate** |

Interpretation: The IPs are **dedicated to the qoder.sh wildcard**; a connection without SNI does not return another customer's certificate → no shared-hosting information leaks. The certificate does not cover `*.qoder.com`/`qoder.com` (separate TLD: `qoder.com` → 139.95.0.9/139.95.4.188, **anycast**, San Mateo/US).

## 15.3 Open port surface (limited, 3 s timeout)

| Port | 8.223.13.163 | 47.57.188.188 |
|---|---|---|
| 443 | **OPEN** (https, 200 `pong`) | **OPEN** |
| 80 | **timeout** (filtered — not even a RST) | **timeout** |
| 22 / 8080 / 8443 / 3306 / 6379 | closed/filtered | closed/filtered |

→ The attack surface is **reduced to 443 only**; no management port leaks (good hardening).

## 15.4 Service behavior (verified over both IPs)

```
GET https://api2.qoder.sh/algo/api/v1/ping  (--resolve → 8.223.13.163)  -> 200 pong
GET https://api2.qoder.sh/algo/api/v1/ping  (--resolve → 47.57.188.188)  -> 200 pong
headers: Server hidden, Set-Cookie: acw_tc=… (Alibaba WAF), x-request-id, ga-request-id,
         x-envoy-upstream-service-time, vary: Origin
```

- `acw_tc` = the **Alibaba Cloud WAF** (Anti-DDoS/WAF) cookie; `x-envoy-upstream-service-time` = Envoy.
- No `Server:` header leaking version/technology (good).
- The error bodies are in Spring Boot format (`timestamp/status/error/path`).

## 15.5 IP map of all `*.qoder.sh` nodes (2026-11-08)

| Host | A records | GA CNAME | Role |
|---|---|---|---|
| `api1.qoder.sh` | 8.212.120.142, 8.223.7.120 | ga-bp138nteqdngrssldlyg0.**aliyunga0017** | infer #1 |
| **`api2.qoder.sh`** | **8.223.13.163, 47.57.188.188** | ga-bp1giuo8szw4jzbd1bjf4.**aliyunga0019** | infer #2 |
| `api3.qoder.sh` | 8.212.20.107, 47.57.13.70 | ga-bp12qa4yfio8dm28febz2.**aliyunga0018** | infer #3 |
| `openapi.qoder.sh` | 8.212.124.35, 47.57.243.249 | ga-bp1ffcpb88nkvl9saz78t.**aliyunga0019** | API + remote |
| `center.qoder.sh` | **8.212.124.35, 47.57.243.249** | **same CNAME** | telemetry/feedback — *same gateway as openapi* |
| `repo1.qoder.sh` | 8.217.80.204, 47.242.109.140 | ga-bp1fc61o7efwbt4j6vo3c.**aliyunga0018** | codebase index #1 |
| `repo2.qoder.sh` | 8.210.159.229, 47.243.240.217 | ga-bp1gmso77nniauv3iaeve.**aliyunga0019** | codebase index #2 |
| `qts1/2/3.qoder.sh` | **all three: 8.210.31.16, 8.218.79.62** | ga-bp1ngj3ukcc5ao9cokv0u.**aliyunga0018** | remote agent (single cluster) |
| `download.qoder.com` | 47.242.29.43, 8.210.184.122 | ga-bp1uzk647e9vr87lw888g.**aliyunga0019** | update download |
| `qoder.com` | 139.95.0.9, 139.95.4.188 | – (anycast) | web/auth |

**Architectural inference:**
1. Every logical service is a **GA pool with 2 IPs** (active/active).
2. `openapi` and `center` **share the same GA instance** → the same L7 pool is a single point of failure.
3. `qts1-3` have the **same 2 IPs** → "3 separate remote-agent nodes" is actually **a single cluster** (the name multiplicity is misleading).
4. All traffic goes through **Alibaba Cloud (AS45102)**; no node has PTR/rDNS → infrastructure hiding.

## 15.6 Risk assessment (IP-focused)

| ID | Finding | CWE | CVSS | Status |
|---|---|---|---|---|
| F-29 | The two infer IPs are **a single ASN/single provider** (AS45102) and `openapi`+`center` share one GA instance → a provider outage takes the whole product down | CWE-1104 | 4.0 (availability) | Evidenced |
| F-30 | `qts1..3` same IP pair → **no regional redundancy**, single point of failure | CWE-1188 | 3.5 | Evidenced |
| F-31 | Only 443 open, 80 filtered, no PTR, no Server header → **good hardening** (negative finding) | – | – | Evidenced |

---

# 16) F-26 EXTENSION — the version flag and `code/sessions`

## 16.1 `X-Qoder-Remote-Api-Version` is not enforced

```
GET /api/v1/remote/environments?type=cloud  (version: 2) -> 200
GET /api/v1/remote/environments?type=cloud  (version: 3) -> 200
GET /api/v1/remote/environments?type=cloud  (version: 5) -> 200      <-- a future version is also accepted
```

→ The flag is **purely advisory**; the server does not differentiate between client versions. It cannot be used as a security boundary for protocol evolution (P-01) (CWE-1059, CVSS 2.0).

## 16.2 The `code/sessions` API is also bearer-only

| Request | Response | Comment |
|---|---|---|
| `GET /api/v1/remote/code/sessions` | **404 NotFound** | no list route |
| `POST /api/v1/remote/code/sessions {}` | **400 `BadRequest`** — "title is required" | the route **exists**, bearer is sufficient, **no HMAC** |

Per the SDK, this family continues with: `POST /api/v1/remote/code/sessions/{id}/worker` (worker register), `…/worker/artifacts/uploads`, `…/worker/artifacts/{name}/complete`. The worker speaks with a session-specific **`worker_jwt`** (`withBearerTokenLiteral(e.worker_jwt)`) — so authorization is **two-layered**: user bearer → session → worker JWT.

**F-26, extended form:** signature verification exists **only** on a few endpoints like `api2/algo/api/v2/model/list`; the `remote/sessions`, `remote/code/sessions`, `remote/environments` family is **bearer-only**. This extends the **inconsistent authorization** (CWE-863) table within the same product → CVSS 4.3 is preserved, the impact scope grows (session opening + code-session opening + worker registration).

| ID | Finding | CWE | CVSS | Status |
|---|---|---|---|---|
| F-32 | `code/sessions` creation is bearer-only (no signature); worker registration uses a separate JWT | CWE-863 | 4.3 | Evidenced |
| F-33 | The API version flag (2/3/5) is not enforced, no version negotiation | CWE-1059 | 2.0 | Evidenced |

---

# 17) FULL SURFACE SCAN — 181 endpoint templates, live status map

## 17.1 Method (bounded and reproducible)

1. **The inventory was produced statically** (not by fuzzing): all `"/api|/algo/api|/sash|/apphub|/v1/..."` templates inside `agent-sdk` (33 MB) + `app-main` (12 MB) → **181 unique templates** (`raw\s28_paths.txt`).
2. **Scan:** **GET only**, `{}` placeholders replaced with random UUIDs, **250 ms interval**, no retry, no body. The 58 templates containing mutation words (`create/update/delete/revoke/accept/upload/…`) were **deliberately skipped** (`raw\s29_scan.csv`).
3. Host mapping: `/algo/*` → `api2.qoder.sh`, the rest → `openapi.qoder.sh`.

## 17.2 Result summary

| Status | Count | Meaning |
|---|---|---|
| **200** | 23 | Authenticated and accessible, returned data |
| 400 | 15 | The route **exists**, a parameter/body is missing |
| 403 | 2 | Signature (HMAC) required |
| 404 | 63 | No route **or** no resource |
| skipped | 58 | Mutation risk → not tried |

## 17.3 Live endpoints returning 200 and the data class they leak

| Endpoint | Data class |
|---|---|
| `/api/v1/userinfo`, `/api/v3/user/status` | identity + plan + `allow_byok` + `nextResetAt` (PII) |
| `/api/v2/user/plan`, `/api/v2/quota/usage`, `/sash/api/v2/me/usage` | plan/quota |
| `/sash/api/v1/ai-conversations/credits-summary` | **peakCredits 131.19 (2026-11-05), totalCredits 393.13** |
| `/sash/api/v1/ai-conversations/credits-heatmap` (12 KB) | daily usage heatmap |
| `/sash/api/v1/ai-conversations/seat-activity` | session/seat activity |
| `/sash/api/v1/me/achievements` | content metadata (`import_kind=memory`, `imported_count=37`, `source_product=quest`) |
| `/api/v1/me/data-policy` | `share_enabled=true`, `stored_share_enabled=true`, `can_update=false` |
| `/api/v1/me/partner_plans` | partner plan status (`{}`-like, 3 B) |
| `/api/v1/remote/environments` | **model catalog + price factors + networking** |
| `/api/v1/remote/sessions` | session list (title, model, origin, permission_mode) |
| `/api/v1/collaboration/{discussions,projects,team-profiles,users/me,me/notifications,users/me/favorites}` | team/collaboration data |
| `/apphub/api/v1/sites/template-categories` | site template categories |
| `/algo/api/v1/ping`, `/algo/api/v2/service/region/endpoints` | health + topology (unauthenticated) |

## 17.4 Inference side — signature distribution

| Endpoint | Method | Result | Signature? |
|---|---|---|---|
| **`/algo/api/v2/service/pro/sse/agent_chat_generation`** | POST | **500** (empty body) — **the real chat SSE endpoint** | **NO** (bearer is sufficient) |
| `/algo/api/v1/webSearch/oneSearch?Encode=1` | POST | **500** (empty body) | **NO** |
| `/algo/api/v2/service/voice/polish` | POST | **200** + `{"success":false,"msgCode":400,"message":"messages must not be empty"}` | NO |
| `/algo/api/v2/service/pro/imageSearch?Encode=1` | POST | **403 `Signature invalid`** | **YES** |
| `/algo/api/v2/byok/check`, `/algo/api/v2/byok/config` | POST/GET | **403 `Signature invalid`** | **YES** |
| `/algo/api/v2/model/list?Encode=1` | GET | **403 `Signature invalid`** | **YES** |

> **Critical:** The chat generation endpoint — the product's eye — **does not require a signature**; signatures exist only on the catalog/BYOK/image-search side. So the "HMAC protected" assumption is only partial.

## 17.5 New findings

| ID | Finding | Class | CWE | CVSS | Status |
|---|---|---|---|---|---|
| **F-34** | `agent_chat_generation` and `oneSearch` return **500 on an empty body** (no validation, it falls into business logic); the endpoints are **unsigned** | Input validation | CWE-20 / CWE-755 | 5.0 | **Evidenced** |
| **F-35** | `voice/polish` returns **HTTP 200** + an error body on the error path (wrong status code) | API hygiene | CWE-684 | 2.0 | **Evidenced** |
| **F-36** | Credit/usage telemetry (`credits-summary`, `credits-heatmap`, `seat-activity`, `achievements`, `v3/user/status`) is accessible with a single bearer; token theft yields the **usage profile + PII** | Information disclosure | CWE-200 | 4.3 | **Evidenced** |
| **F-37** | Signature enforcement is **inconsistent** across endpoints: chat/web search open, catalog/BYOK/image search closed | Authorization | CWE-863 | 4.6 | **Evidenced** |

## 17.6 Artifacts

```
raw\s28_paths.txt       181 templates, grouped
raw\s28_paths.txt.list  flat list
raw\s29_scan.txt        result summary (200/400/403/404)
raw\s29_scan.csv        host,path,status,bytes (machine readable)
raw\s25_remote_api.txt  /remote* client surface (SDK)
raw\s26_employee.txt    the employee concept (absent from the client)
```

---

# 18) WE PUSHED THE BOUNDARY — the signature engine (WASM) dissected

## 18.1 Why couldn't it be found in JS?

`prepareRequest` / `prepareInferRequest` are not JS: the class in the SDK binds directly to **WASM** (`Kt.qodercontext_prepareInferRequest`, `__wbindgen_*`). So the **COSY signature is produced in Rust→WASM** (anti-tamper). There is no key/header on the JS side.

## 18.2 Module extraction

- **6 inline base64 WASM** modules were found in the SDK; the largest (1.38 MB) is the `tree_sitter_bash` (parser) output.
- The signature module: **298,606 bytes**, name **`qoder_auth_wasm`** → `raw\qoder_sign_ctx.wasm` (saved).
- Exports: `qodercontext_new`, **`qodercontext_prepareRequest`**, **`qodercontext_prepareInferRequest`**, `qodercontext_refreshAuthFields`, `qodercontext_get_external_providers_access`, `generate_runtime_auth_fields`, `profileencryptor_header`.

## 18.3 The protocol emerging from the WASM data section (evidence)

```
/sign_d?host=<host>&query=A&t=<ts>&s=<sig>          <-- signature service call
http://203.107.1.1/../sign_d?host=…&query=A&t=…&s=…  <-- over the HTTPDNS bootstrap IP, PLAIN HTTP (!)
Bearer COSY            (Authorization prefix)
authsigncosy           (signature scheme name)
Date · Appcode · Signature · X-Model-Key · X-Model-Source
Accept: text/event-stream · Cache-Control: no-cache · Connection
/api/v2/service/       (inference path prefix)
Key must be 16 bytes, got …        (profile/AES key is 16 bytes)
HKDF expand: 32-byte output is always valid
"2FyLCB3YXIgbmV2ZXIgY2hhbmdlcw=="  ->  ", war never changes"  (developer easter egg)
```

Rust crate traces (panic paths): `sha2-0.1`, `hmac-0.1`, `der`/ASN.1, HKDF, `getrandom`; source file: **`src/request_prepare.rs`**; compiling user path: **`/Users/zhangxun/.cargo/registry/…`**.

So the expected behavior behind `403 {"code":"101","message":"Signature invalid"}` is:
signature = **COSY(HMAC-SHA256 + HKDF, 16-byte server key, host+query+timestamp)**, the key arrives with the session.

## 18.4 Live attempt: `/sign_d` is absent on the public hosts

```
GET https://openapi.qoder.sh/sign_d?host=api2.qoder.sh  -> 404
GET https://api2.qoder.sh/sign_d?host=api2.qoder.sh     -> 404
GET https://qoder.com/sign_d?host=api2.qoder.sh         -> 404 NotFound
```

→ The signature service runs over the **internal network / bootstrap-IP path**; it is not reachable from outside. This is why the signed `model/list` **could not be completed** (honest limit).

## 18.5 New findings

| ID | Finding | Class | CWE | CVSS | Status |
|---|---|---|---|---|---|
| **F-38** | The signature logic has been moved into WASM, no key on the client → good design (negative finding) but it **raises the reverse-engineering bar** | Defense | – | – | Evidenced |
| **F-39** | The WASM panic paths leak the **developer username + build paths** (`/Users/zhangxun/.cargo/…`, `src/request_prepare.rs`) | Information disclosure | CWE-209 | 2.5 | **Evidenced** |
| **F-40** | A **plain-HTTP** bootstrap address (`http://203.107.1.1/../sign_d`) is embedded for the signature service → if that path is used, MITM can inject signatures | Channel security | CWE-319 | 5.9 | **Conditional** (activity of the fallback is unproven) |
| **F-41** | The profile encryption key is **16 bytes** (`Key must be 16 bytes`) + `profileencryptor_header` → an AES-128-class key, comes from the session | Cryptography | CWE-326 | 3.1 | Evidenced (design) |

## 18.6 Artifacts

```
raw\qoder_sign_ctx.wasm   298,606 B — signature module (qoder_auth_wasm)
raw\qoder_signer.wasm     1,380,769 B — tree_sitter_bash (unrelated, largest candidate)
raw\s31_wasm.txt / s32_wasm_signer.txt   export + string dump
raw\s30_signer.txt        JS-side signature traces (the WASM binding)
```

> **Boundary statement:** Unauthorized access to the signed endpoints (`model/list`, `byok/*`, `imageSearch`) was **not attempted / did not succeed**. What was done: **documented** calls with our own token + static WASM analysis.

## 18.7 Node isolation test (complementary)

| Host | `/algo/api/v1/ping` | `/api/v1/userinfo` | `/` |
|---|---|---|---|
| `repo1.qoder.sh` | **200** | 404 | 404 |
| `repo2.qoder.sh` | **200** | 404 | 404 |
| `qts1.qoder.sh` | **200** | 404 | 404 |
| `center.qoder.sh` | **200** | **200** | 404 |
| `download.qoder.com` | 404 | 404 | **403** (listing forbidden) |

- `repo*`/`qts*` share the common gateway template (the `/algo/*` health endpoint) but **do not serve the openapi routes** → service isolation is correct.
- **`center` = `openapi`** confirmed (same origin; the §15.5 guess proven) → the same GA instance under two different brand names.
- `download.qoder.com` is object storage: directory listing 403, no API.

---

# 19) WASM LINE BY LINE — `qoder_auth_wasm` dissection

## 19.1 Module anatomy (298,606 B)

| Section | Size | Note |
|---|---|---|
| type | 357 B | **45 signatures** |
| import | 1,915 B | **31 wasm-bindgen imports** |
| function | 774 B | **772 defined functions** |
| table / memory / global | 7 / 3 / 9 B | single table + memory |
| export | 923 B | **34 exports** |
| element | 421 B | indirect call table |
| code | **237,359 B** | wasm bytecode (773 function bodies) |
| data | 56,798 B | strings + constants |

## 19.2 Imports (the JS ↔ WASM bridge, 31 of them)

`__wbg_getRandomValues_*` (2 variants) · `__wbg_randomFillSync_*` · `__wbg_crypto_*` · `__wbg_msCrypto_*` · `__wbg_node_*` · `__wbg_process_*` · `__wbg_versions_*` · `__wbg_require_*` · `__wbg_now_*` (→ `Date.now()`) · `__wbg_new_with_length_*` / `__wbg_length_*` / `__wbg_subarray_*` (→ `Uint8Array`) · `__wbg_static_accessor_{GLOBAL,GLOBAL_THIS,SELF,WINDOW}` · wasm-bindgen throw/cast.

> So **randomness and time come from JS** (`crypto.getRandomValues`, `Date.now`), the crypto math is in WASM.

## 19.3 Export table (34) — the full crypto API

| Export | Signature | Function |
|---|---|---|
| `qodercontext_new` | 9×i32 | Session context (token, device, version) |
| `qodercontext_prepareRequest` | **14×i32** | Signed request production (the main engine) |
| `qodercontext_prepareInferRequest` | 10×i32 | Special signature for the inference endpoint |
| `qodercontext_refreshAuthFields` | 4×i32 | Refresh the auth fields |
| `qodercontext_get_external_providers_access` | 2×i32 | BYOK/external-provider gate |
| `requestresult_url` / `_headers` / `_headerCount` / `_body` | — | Parts of the produced request |
| `credential_storage_encrypt/decrypt` | 5×i32 | **Token/credential vault** |
| `model_cache_encrypt/decrypt` | 5×i32 | **The `catalog-v7` (QMC) decryptor** |
| `decrypt_server_response` | 3×i32 | **The `Encode=1` response cipher** |
| `profile_encrypt` / `profileencryptor_new` / `_header` / `_encryptChunk` | — | Profile encryption (chunked) |
| `generate_runtime_auth_fields` | 3×i32 | Runtime signature fields |
| `build_httpdns_url` / `get_httpdns_account_id` / `_config` / `_secret_key` | — | **HTTPDNS** client |
| `get_profile_key_fingerprint` | 1×i32 | Key fingerprint |
| `get_external_providers_feature_gate_fallback` | 1×i32 | Feature-gate fallback |

## 19.4 Signature protocol — at byte level

```
@0x00B1  'http://203.107.1.1/'      <- HTTPDNS bootstrap IP (plain HTTP)
@0x00C6  '/sign_d?host='            <- signature service path
@0x00D5  '&query=A&t='              <- the query=A constant + timestamp
@0x00E2  '&s='                      <- the signature parameter
@0x00E8  'Bearer COSY.'             <- Authorization prefix (COSY)
```

Combined request: **`GET http://203.107.1.1/sign_d?host=<host>&query=A&t=<ms>&s=<signature>`** — `t` = `Date.now()` (import `__wbg_now`), `s` = the signature computed in WASM. The obtained headers are added to the request as `Date · Appcode · Signature · X-Model-Key · X-Model-Source`.

## 19.5 Crypto stack (string evidence)

```
@0x05A3 'AES-256-GCM chunk encrypt failed: '   -> profile chunked AES-256-GCM
@0x05C9 'RSA-OAEP encrypt failed: '            -> key wrapping RSA-OAEP
@0x05E5 'AES-GCM encrypt failed: '
@0x061F 'AES-GCM decrypt failed: '
@0x0160 'Key must be 16 bytes, got '          -> 16-byte profile key
@0x06B3 '{"version":"v1","requestId":"'    -> start of the auth envelope
@0x06D2 '","info":"'  @0x06DE '","cosyVersion":"'  @0x06F1 '","ideVersion":""}'
@0x0705 '{"account_id":"'  @0x0716 '","secret_key":"'   -> HTTPDNS identity JSON
```

Crate traces: `sha2-0.1`, `hmac-0.1`, HKDF, `num-bigint-dig-0.8.6`, `base64-0.22.1`, `generic-array-0.14.7`, `der`/ASN.1; compiler: **rust 1.93.0 / aarch64-apple-darwin**.

## 19.6 Findings

| ID | Finding | Class | CWE | CVSS | Status |
|---|---|---|---|---|---|
| **F-42** | Profile/credential data is wrapped with **AES-256-GCM** + the key with **RSA-OAEP**, tokens in a separate vault → solid design (negative finding) | Cryptography | – | – | Evidenced |
| **F-43** | The HTTPDNS credentials (`account_id`, `secret_key`) are carried in WASM as **plain JSON**; if they leak, DNS responses can be poisoned | Credentials | CWE-522 / CWE-441 | 5.5 | Evidenced (design) |
| **F-44** | The bootstrap/signature call is **`http://203.107.1.1/…` (plain HTTP)** → MITM signature/DNS injection; no TLS upgrade | Channel security | CWE-319 | **6.5** (the upgraded form of F-40) | **Conditional** (fallback activation unproven) |
| **F-45** | Build provenance leak: `/Users/zhangxun/.cargo/…`, `rsproxy.cn-e3de039b…`, rust 1.93.0 aarch64-apple-darwin, `src/request_prepare.rs` | Information disclosure | CWE-209 | 2.5 | Evidenced |
| **F-46** | `decrypt_server_response` + `model_cache_decrypt` are inside the WASM: response/catalog decryption happens **client-side** (the key comes from the session) → server-side encryption alone does not provide integrity | Cryptography | CWE-320 | 3.4 | Evidenced (design) |

## 19.7 Where we stopped (the honest limit)

Reproducing the signature requires the **session key** passed to `qodercontext_new`; this key comes from the server (login/jobToken flow) and is held inside the WASM. What we have:
- the signature **URL template** ✔, the **header set** ✔, the **crypto primitives** ✔, the **export signatures** ✔,
- but the **COSY key** ✘ → signed endpoints like `model/list` still return 403.

What continuing would require: standing the WASM up in Node with the `wasm-bindgen` glue and reverse-deriving the `qodercontext_new` inputs (the `qodercontext_new` subtree of the 772 functions ≈ 50–80 functions) and finding where the 16-byte key is derived from. That could be the next step.

Artifacts: `raw\qoder_sign_ctx.wasm`, `raw\s33_wasm_parse.txt`, `raw\s34_wasm_exports.txt`.

---

# 20) `qodercontext_new` — the "9 inputs" SOLVED

## 20.1 JS wrapper (wasm-bindgen glue, inside the bundle)

```js
constructor(A,e,t,i){                       // JS: 4 arguments
  l=im(A), c=im(e), Q=im(t), n=QX(i)?0:im(i);
  Kt.qodercontext_new(a, l,g, c,B, Q,E, n,r);   // WASM: retptr + 4×(ptr,len) = 9 slots
}
prepareRequest(A,e,t,i,n,r){ ... }             // JS: 6 arguments → WASM 14 slots
prepareInferRequest(A,e,t,i){ ... }            // JS: 4 arguments → WASM 10 slots
```

## 20.2 The real call site (crucial evidence, @0x011E7188)

```js
let r = await QoderCredentialStorage.getMachineId();      // 1) machine id
let { QoderContext: s } = await initWasm();
let a = new s(
        r,                                                // 1) machineId
        COSY_VERSION,                                     // 2) "1.1.64"
        JSON.stringify({uid:"", encrypt_user_info:"", key:""}),  // 3) userInfo (empty when anonymous)
        JSON.stringify(getClientMetadata())               // 4) client metadata
);
let e = a.prepareRequest(host, "/api/v3/service/region/endpoints", "GET", "sign", undefined, undefined);
```

**Input map:**

| # | Argument | Source | Value (on this machine) |
|---|---|---|---|
| 1 | `machineId` | `~/.qoder/.auth/[REDACTED]` (36 B) | **redacted** |
| 2 | `COSY_VERSION` | the constant `s5 \|\| "1.1.64"` | `"1.1.64"` |
| 3 | `userInfo` | `{uid, encrypt_user_info, key}` — **empty** on the anonymous path | `""` when anonymous ✔ |
| 4 | `clientMetadata` | `getClientMetadata()` | `COSY_MACHINE_OS = x86_64_win32`, hostname hash… |

Helper constants: `COSY_MACHINE_OS=<arch>_<platform>`, `COSY_MACHINE_HOSTNAME=norm(hostname)`, `P6A="/api/v3/service/region/endpoints"`, `Xri="/api/v5/…"`; in `auth` mode an extra header: **`x-gw-user-id`**.

## 20.3 Why does `region/endpoints` work without auth?

Because the signature is produced **in "sign" mode with an anonymous context** — `uid="", key=""`. So the signature derives only from **machineId + COSY_VERSION + metadata + t**. That is why: `GET /algo/api/v2/service/region/endpoints` → **200** (tokenless), `model/list` → **403** (`auth` mode, requires `uid`+`key`).

## 20.4 Closed / still open

| Question | Status |
|---|---|
| Signature template and URL | ✔ solved (`/sign_d?host=&query=A&t=&s=`) |
| Header set | ✔ solved (`Date, Appcode, Signature, X-Model-Key, X-Model-Source`) |
| WASM export/import/signature map | ✔ solved (34 exports, 31 imports, 772 functions) |
| `qodercontext_new` inputs | ✔ solved (4 args → 9 slots) |
| COSY version / machine constants | ✔ `1.1.64`, `<arch>_<platform>` |
| **Anonymous signature production** | ✔ mathematically possible (we have machineId + the constants) |
| **Authenticated signature** (`model/list`, `byok/*`, `imageSearch`) | ✘ `userInfo.key` (16 B) + `encrypt_user_info` come from the server session |

## 20.5 Findings

| ID | Finding | Class | CWE | CVSS | Status |
|---|---|---|---|---|---|
| **F-47** | The signature context is bound to the **machine identity**; the machine id is plain text on disk (`~/.qoder/.auth/[REDACTED]`) | Identity | CWE-312 | 3.7 | Evidenced |
| **F-48** | The anonymous signature path (`sign` + empty userInfo) can produce signatures for the unauthenticated endpoints → a signature alone is not authorization | Authorization | CWE-863 | 3.9 | Evidenced |
| **F-49** | The authenticated signature requires a 16 B key from the server → **the key does reach the client**; with a memory dump, signature forgery is theoretically possible | Cryptography | CWE-522 | 5.0 | Evidenced (design) |

## 20.6 The next (and last) step

Standing up the `wasm-bindgen` glue in Node and producing a signature **with an anonymous context** is technically possible (we have: the module, machineId, COSY_VERSION=1.1.64, metadata). But the `{uid, encrypt_user_info, key}` triple needed for **authenticated** endpoints like `model/list` lives **only in the running process memory** (the server provides it). Therefore:

- **The furthest point reachable by static analysis is here.**
- Breaking the authenticated signature = **reading live process memory** (memory dump + WASM heap scan) → a separate authorization/work stream and a serious time cost.

> From a reporting standpoint: the signature mechanism is **mapped end to end**; only the 16-byte session key is missing. That is not "unbreakable" but "not breakable by static analysis alone".
