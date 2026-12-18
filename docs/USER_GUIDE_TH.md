# คู่มือการติดตั้งและใช้งาน SENTRY-IR (Forensic Analyzer)

เอกสารนี้เป็นคู่มือสำหรับผู้ดูแลระบบ นักวิเคราะห์เหตุการณ์ (IR Analyst / Manager) และนักพัฒนาที่รับช่วงต่อในการติดตั้ง ใช้งาน ดูแล และพัฒนาต่อยอดระบบ **SENTRY-IR (Forensic Analyzer)**

> **เอกสารที่เกี่ยวข้อง**
> - ภาพรวมโปรเจกต์ภาษาอังกฤษ: [README.md](../README.md)
> - คู่มือปฏิบัติการ Production (Reverse Proxy TLS, Backup/Restore, Monitoring): [docs/operations.md](operations.md)
> - คู่มือสถาปัตยกรรมและ Memory สำหรับผู้พัฒนาต่อ: [CLAUDE.md](../CLAUDE.md)
> - รายการงานที่เปิดค้างอยู่ (Open Items): [docs/OPEN.md](OPEN.md)

---

## 1. ภาพรวมระบบ (System Overview)

**SENTRY-IR** เป็นแพลตฟอร์มวิเคราะห์ไฟล์ Log และสร้างลำดับเหตุการณ์โจมตีทางนิติวิทยาศาสตร์ดิจิทัล (Forensic Reconstruction) แบบ **Standalone ใน 1 Container** โดยไม่ต้องติดตั้ง SIEM Agent ทำงานบนฐานข้อมูล DuckDB SQL และออกแบบให้รองรับการทำงานแบบออฟไลน์ (Air-Gap) หลังขั้นตอนการ Build Image

### แนวคิดหลักของระบบ
1. **พิสูจน์ความบริสุทธิ์ของหลักฐาน (Chain of Custody):** คำนวณค่าแฮช **SHA-256** ทันทีที่อัปโหลด เก็บไฟล์ต้นฉบับโดยไม่แก้ไข ตรวจสอบแฮชซ้ำก่อนทุกการประมวลผล และบันทึกทุกการกระทำลง Custody Log แบบผูกแฮชต่อกันเป็นลูกโซ่ (Hash Chain)
2. **มาตรฐานเวลาเดียว (GMT+7 / Asia/Bangkok):** แปลงเวลาจากทุกแหล่งข้อมูลให้อยู่บนแกนเวลาเดียวกัน พร้อมเก็บข้อความเวลาต้นฉบับ (`ts_raw`) ไว้ตรวจสอบย้อนหลัง
3. **ตรวจจับหลายระดับด้วย Baseline เฉพาะเคส:** ผสานกฎเฉพาะผลิตภัณฑ์ (คำนวณเส้นแบ่งจากพฤติกรรมปกติของเคสนั้นเองด้วย `2×P99`, TRW, CUSUM), กฎมาตรฐาน **SigmaHQ** ที่คอมไพล์เป็น SQL ตั้งแต่ตอน Build Image และฐานข้อมูล Offline Threat Intel + MITRE ATT&CK v20.1
4. **Human-in-the-Loop AI:** AI ทำหน้าที่อธิบายเหตุผลของแต่ละการแจ้งเตือนและช่วยร่างบทสรุปผู้บริหารโดยอ้างอิงหลักฐานจริงเท่านั้น **AI ไม่มีสิทธิ์ตัดสินใจแทนมนุษย์** กราฟเส้นทางโจมตีและรายงานจะสร้างจากรายการที่นักวิเคราะห์ยืนยันแล้วเท่านั้น

---

## 2. การติดตั้งและเริ่มต้นใช้งาน (Installation & First Setup)

### 2.1 ความต้องการระบบ (Prerequisites)
- เครื่องเซิร์ฟเวอร์ Linux / Windows / macOS ที่ติดตั้ง **Docker Engine 24+** และ **Docker Compose v2**
- RAM แนะนำอย่างน้อย **8 GB** (ค่าเริ่มต้น container cap `PROD_MEM_LIMIT=8g`, DuckDB spill ลงดิสก์อัตโนมัติที่ `DUCKDB_MEMORY_LIMIT=2GB`)
- พื้นที่ดิสก์ว่างอย่างน้อย **2.5 เท่า** ของขนาดไฟล์ Log ที่จะอัปโหลด (ตามค่า `UPLOAD_DISK_FACTOR=2.5`)
- **อินเทอร์เน็ตใช้เฉพาะตอน Build Image** (โหลด npm, pip และไฟล์ SigmaHQ commit ที่ปักหมุดไว้) หลังจากสร้าง Image แล้วสามารถใช้งานวิเคราะห์เคสแบบออฟไลน์ได้ 100%

### 2.2 ขั้นตอนการติดตั้ง
1. **คัดลอกไฟล์ตั้งค่า `.env`**
   ```bash
   cp .env.example .env
   ```
   ปรับค่าที่จำเป็นใน `.env` (ห้าม commit ไฟล์ `.env` ขึ้น Git):
   - หากวางหลัง Reverse Proxy (Nginx/Caddy) ให้ตั้ง `BIND_HOST=127.0.0.1`, `TRUSTED_PROXY_IPS=127.0.0.1,::1,<docker-bridge-gateway>` และ `PUBLIC_URL=https://your-domain` (ดูรายละเอียดใน [docs/operations.md](operations.md))
   - หากต้องการปรับระยะเวลาลบข้อมูลอัตโนมัติหลังปิดเคส ตั้งค่า `RETENTION_DEFAULT_DAYS` (ค่าเริ่มต้น `30` วัน)

2. **Build และรัน Container**
   ```bash
   docker compose up -d --build
   ```
   ตรวจสอบสถานะให้ขึ้น `healthy`:
   ```bash
   docker compose ps
   curl -s http://127.0.0.1:8091/api/health
   ```

3. **สร้างบัญชี `superadmin` แรกของระบบ**
   ระบบไม่มีหน้าสมัครสมาชิกด้วยตนเอง (Sign-up) เพื่อควบคุมการเข้าถึงหลักฐานลูกค้า ให้สร้างบัญชีแรกผ่าน CLI:
   ```bash
   docker exec -it forensic-analyzer-forensic-analyzer-1 \
     python tools/create_user.py add admin@corp.example --name "IR Lead" --role superadmin
   ```

4. **อัปเดตฐานข้อมูล Offline Threat Intel (แนะนำ)**
   ```bash
   docker exec forensic-analyzer-forensic-analyzer-1 python tools/refresh_intel.py
   ```
   *(หากต้องการดึงข้อมูลจาก abuse.ch เช่น ThreatFox, URLhaus, MalwareBazaar ให้ใส่ `ABUSECH_AUTH_KEY` ใน `.env` ก่อนรัน)*

5. **สร้างและอัปโหลดแม่แบบรายงาน Word (.docx) ไทย/อังกฤษ (ถ้าต้องการส่งออก Word)**
   ```bash
   docker exec forensic-analyzer-forensic-analyzer-1 python tools/build_report_templates.py
   ```
   ระบบจะสร้างไฟล์แม่แบบ 2 ภาษา (`forensic-report-template-th.docx` และ `forensic-report-template-en.docx`) จากนั้นนำไฟล์ไปอัปโหลดในหน้าเว็บที่เมนู **Manage → Settings**

6. **เข้าใช้งานผ่านเว็บเบราว์เซอร์**
   เปิด `http://localhost:8091` (หรือโดเมน HTTPS ที่ตั้งไว้) แล้วลงชื่อเข้าใช้ด้วยบัญชีที่สร้างในข้อ 3

---

## 3. สิทธิ์ผู้ใช้งาน 4 ระดับ (RBAC)

ระบบแบ่งสิทธิ์ตามหลัก **Separation of Duties** และ **Least Privilege** (NIST SP 800-53 AC-3 / AC-5 / AC-6):

| บทบาท (Role) | เข้าถึงข้อมูลลูกค้า / สืบสวน | จัดการลูกค้า / ปิด-เปิด Task / ลบเคส / Legal Hold | จัดการบัญชีผู้ใช้ / LLM / Settings / Metrics |
|---|:---:|:---:|:---:|
| **`superadmin`** | ได้ทั้งหมด | ได้ทั้งหมด | ได้ทั้งหมด (รวมบัญชี `superadmin`) |
| **`admin`** | **ไม่ได้** (แยกสิทธิ์เด็ดขาด) | **ไม่ได้** | ได้ทั้งหมด (ยกเว้นบัญชี `superadmin`) |
| **`manager`** | ได้ทั้งหมด | ได้ทั้งหมด | ไม่ได้ |
| **`analyst`** | สืบสวน, สร้าง Task ใต้ลูกค้าที่มีอยู่, อัปโหลด, รีวิว, ร่างรายงาน | ไม่ได้ | ไม่ได้ |

### คำสั่ง CLI จัดการบัญชีผู้ใช้
```bash
# เพิ่มบัญชี (หรือรีเซ็ตรหัสผ่าน/เปลี่ยนชื่อ-บทบาทหากมีอีเมลเดิมอยู่แล้ว)
docker exec -it forensic-analyzer-forensic-analyzer-1 \
  python tools/create_user.py add analyst@corp.example --name "Somchai" --role analyst

# แสดงรายชื่อบัญชีทั้งหมด
docker exec forensic-analyzer-forensic-analyzer-1 python tools/create_user.py list

# เปลี่ยนบทบาท (รหัสผ่านเดิมยังอยู่ และยกเลิก session เดิมทันที)
docker exec forensic-analyzer-forensic-analyzer-1 \
  python tools/create_user.py role analyst@corp.example manager

# ลบบัญชี
docker exec forensic-analyzer-forensic-analyzer-1 \
  python tools/create_user.py remove analyst@corp.example
```

---

## 4. โครงสร้างเมนูหน้าเว็บ (Navigation Overview)

เมนูด้านซ้ายแบ่งเป็น 2 กลุ่มตามสิทธิ์ของผู้ใช้งาน:

- **กลุ่ม Work** *(สำหรับ `analyst`, `manager`, `superadmin`)*
  - **Dashboard:** ภาพรวมองค์กรลูกค้า Incident Tasks ที่เปิดอยู่ สถิติการตรวจจับ และสถานะงานที่ต้องติดตาม
  - **Incident Tasks:** ศูนย์รวมงานสืบสวนทั้งหมด สร้าง Task ใหม่ อัปโหลดไฟล์หลักฐาน และกดเข้าไปทำงานตามขั้นตอน 7 ขั้นตอน
  - **Reports:** รวมไฟล์รายงานฉบับร่างและฉบับสมบูรณ์ของทุก Task เพื่อให้ดาวน์โหลดได้จากที่เดียว
- **กลุ่ม Manage**
  - **Customers** *(สำหรับ `analyst`, `manager`, `superadmin`)*: ดูรายชื่อลูกค้าและ Task ภายใต้ลูกค้านั้น (`manager`/`superadmin` สามารถสร้าง/ลบลูกค้าได้)
  - **LLM** *(สำหรับ `admin`, `superadmin`)*: จัดการโปรไฟล์ AI Model (OpenAI-compatible, Anthropic, Ollama), ทดสอบการเชื่อมต่อ, เลือกเปิด/ปิด Active Profile และตั้งค่า Enrichment API Keys
  - **Settings** *(สำหรับ `admin`, `superadmin`)*: จัดการบัญชีผู้ใช้, อัปโหลดโครงร่างรายงาน Word (TH/EN Report Skeletons), และตั้งค่านโยบายการเก็บรักษาข้อมูล (Post-Close Retention Policy)

---

## 5. ขั้นตอนการสืบสวน 7 ขั้นตอน (Incident Task Workflow)

งานสืบสวนจะจัดกลุ่มเป็น **Customer → Incident Task** โดย 1 Task สามารถมีไฟล์หลักฐานได้หลายไฟล์จากหลายอุปกรณ์ (เช่น Firewall + Windows + Entra ID) และระบบจะประมวลผลเชื่อมโยงข้ามไฟล์ให้ใน 7 ขั้นตอน:

### ขั้นที่ 1: Evidence (นำเข้าและตรวจหลักฐาน)
- สร้าง Incident Task ภายใต้ลูกค้า แล้วอัปโหลดไฟล์ Log (รองรับไฟล์เดี่ยว, `.gz`, `.zip` สูงสุดไฟล์ละ 10 GB หลังแตกไฟล์)
- **รูปแบบ Log ที่รองรับโดยตรง (Built-in Profiles):**
  - **Firewall:** Palo Alto PAN-OS Traffic CSV, Check Point SmartConsole CSV / Log Exporter, FortiGate Traffic Log
  - **OS / Endpoint:** Windows Security & Sysmon (`.evtx`, XML, Splunk WinEventLog text, Winlogbeat/NXLog JSON, OTRF flat JSON, Event Viewer CSV/TXT, PowerShell `Export-Csv`), Microsoft Defender, Linux / VMware ESXi `auth.log`
  - **Cloud / SaaS:** Microsoft Entra ID (CSV & Azure Monitor JSON), Exchange Online Message Trace, Supabase HTTP/Storage Access CSV
- **Universal Ingest (สำหรับฟอร์แมตอื่น):** หากอัปโหลดไฟล์ CSV/TSV, JSON/NDJSON, KV, XML, ECS, CEF, LEEF หรือ Syslog ที่ยังไม่มี Built-in Profile ระบบจะวิเคราะห์โครงสร้างให้อัตโนมัติและติดป้ายสถานะความน่าเชื่อถือ:
  - `documented` (Admiralty B) — โปรไฟล์มาตรฐานที่อ้างอิงเอกสารผู้ผลิต
  - `confirmed` (Admiralty C) — โปรไฟล์ที่นักวิเคราะห์เคยตรวจสอบและยืนยันแล้วสำหรับลูกค้ารายนี้
  - `inferred` (Admiralty D) — โครงสร้างที่ระบบคาดเดาใหม่ **จะล็อกการออกรายงาน/ปิด Task และงดสร้าง FD-ID จนกว่านักวิเคราะห์จะกดยืนยันหรือแก้ไข Mapping**
- สามารถตรวจสอบค่า **SHA-256 Custody**, ช่วงเวลาที่ไฟล์ครอบคลุม (พร้อมแจ้งเตือนวันที่มีข้อมูลหายไป), และกด **Verify** เพื่อตรวจแฮชซ้ำได้ตลอดเวลา

### ขั้นที่ 2: Timeline (เส้นเวลาเหตุการณ์รวม)
- แสดงเหตุการณ์ทั้งหมดจากทุกไฟล์ใน Task เรียงตามเวลา `GMT+7`
- ค้นหาและกรองตาม IP, ผู้ใช้, Host, ประเภทเหตุการณ์, ช่วงเวลา หรือดูหมุดแจ้งเตือนระดับ Low/Medium จาก SigmaHQ

### ขั้นที่ 3: Attack Events (ตรวจสอบและยืนยันเหตุการณ์โจมตี)
- แสดงรายการข้อเสนอแนะ (Suggestions) ที่ระบบตรวจจับได้จากทั้ง 3 ชั้น (Per-Product Rules + SigmaHQ + Offline Threat Intel)
- หากเปิดใช้งาน LLM Profile ระบบจะรัน **AI Review** ในพื้นหลังเพื่ออธิบายหลักฐานและบริบทของแต่ละรายการ (แต่ AI ไม่สามารถกดยืนยันแทนได้)
- นักวิเคราะห์ตรวจสอบหลักฐานต้นฉบับแล้วเลือกตัดสินแต่ละรายการ:
  - **Accept (ยืนยัน)** หรือ **Modify (ยืนยันพร้อมปรับรายละเอียด/โน้ต)** → นับเป็นเหตุการณ์โจมตีที่พิสูจน์แล้ว
  - **Reject (ปฏิเสธ / False Positive)** → บันทึกเหตุผลไว้ใน Audit Trail และไม่นำไปสร้าง Attack Path
- *หมายเหตุ:* ขั้นตอนถัดไป (Attack Timeline, Attack Path, Report) จะยึดเฉพาะรายการที่ผ่านการยืนยันแล้วเท่านั้น

### ขั้นที่ 4: Attack Timeline (เส้นเวลาการโจมตี)
- ร้อยเรียงเหตุการณ์ที่ได้รับการยืนยันแล้วตามลำดับเวลา พร้อมระบุ MITRE ATT&CK Tactic/Technique, เครื่องต้นทาง-ปลายทาง, บัญชีผู้ใช้ และแหล่ง Log

### ขั้นที่ 5: Attack Path (กราฟเส้นทางโจมตี)
- แสดงแผนภาพความเชื่อมโยงระหว่างเครื่อง โพรเซส และบัญชีผู้ใช้ข้ามไฟล์หลักฐาน (อ้างอิงหลักการ BackTracker)
- แจ้งเตือน **Evidence Gaps** เช่น เครื่องที่ปรากฏเป็นเป้าหมายใน Firewall Log แต่ยังไม่มี Host Log หรือช่วงเวลา Log ของเครื่องนั้นสิ้นสุดก่อนเครื่องอื่น ≥24 ชั่วโมง

### ขั้นที่ 6: IOCs (ตัวบ่งชี้การบุกรุก)
- รวบรวม Indicators of Compromise (IP, Domain, URL, Hash, Account) จากเหตุการณ์ที่ยืนยันแล้ว พร้อมทำ **Defang** อัตโนมัติ (เช่น `1[.]2[.]3[.]4`, `hxxps://...`) เพื่อส่งออกเป็น CSV/TXT นำไปบล็อกบน Firewall/EDR ได้ปลอดภัย

### ขั้นที่ 7: Report (สร้างและส่งออกรายงาน)
- เลือกภาษาของรายงาน (**ไทย** หรือ **อังกฤษ**), ระบุผู้ตรวจทาน/ผู้อนุมัติ แล้วกดสร้างฉบับร่าง:
  - **Word Document (`.docx`)** — เติมข้อมูลลงแม่แบบพร้อมตาราง Custody, Timeline, ภาพ Attack Path, รายการ Findings และบทสรุปผู้บริหารที่ร่างโดย AI (พร้อมตัวอ้างอิง `[F..]` ตรวจสอบกับฐานข้อมูลจริง)
  - **OASIS STIX 2.1 Bundle** (`.json`)
  - **MITRE ATT&CK Navigator 4.5 Layer** (`.json`)
  - **VERIS 1.4 Incident Record** (`.json`)
- เมื่อปิดเคสแล้ว `manager` หรือ `superadmin` สามารถกด **Close Task** พร้อมกำหนดระยะเวลาการเก็บรักษาข้อมูลเฉพาะ Task (หรือเปิด **Legal Hold** เพื่อป้องกันการลบอัตโนมัติ)

---

## 6. การตั้งค่า AI / LLM (Manage → LLM)

- การตั้งค่าโมเดล AI ทำผ่านหน้าเว็บ **Manage → LLM** เท่านั้น (ไม่ใช้ค่า `LLM_PROVIDER` ใน `.env` แล้ว) โดยคีย์ API จะถูกเก็บแยกใน `AUTH_DIR/llm/` ด้วยสิทธิ์ `0600`
- รองรับผู้ให้บริการ: **OpenAI-compatible Cloud API** (เช่น OpenAI, Groq, vLLM), **Anthropic**, และ **Ollama** (เชื่อมต่อผ่าน `/api/chat` แบบ native เพื่อคุม context window `num_ctx` และ seed)
- หากไม่มี Active Profile ใดถูกเปิดใช้งาน ระบบจะปิดฟีเจอร์ AI อัตโนมัติ โดยกลไกตรวจจับและการวิเคราะห์เชิงนิติวิทยาศาสตร์ทั้งหมดยังทำงานได้ตามปกติ
- ระบบจัดคิว LLM เป็น 3 ระดับความสำคัญ (`P0` งานโต้ตอบเร่งด่วน เช่น Copilot/ร่างสรุปรายงาน → `P1` งานรีวิวกลุ่ม → `P2` Background AI Review ซึ่งจะถูกพักชั่วคราวเมื่อมีงาน `P0`/`P1` เข้ามา และกลับมาทำต่อเองอัตโนมัติ)

---

## 7. คู่มือสำหรับผู้พัฒนาที่รับช่วงต่อ (Developer Handover)

### 7.1 แผนที่เอกสารความจำ (Memory & Architecture `.md`)
ก่อนเริ่มแก้โค้ด แนะนำให้อ่านเอกสารต่อไปนี้ตามลำดับ:
1. **[CLAUDE.md](../CLAUDE.md)** — คู่มือหลักของสถาปัตยกรรม โครงสร้างโฟลเดอร์ กฎการพัฒนา ข้อควรระวังเรื่อง Line Endings (CRLF/LF) และวิธีทำงานกับ repo นี้
2. **[docs/OPEN.md](OPEN.md)** — รายการงานที่ยังค้างอยู่ จุดที่สร้างแล้วแต่ยังรอวัดผล และแผนขยายการรองรับผลิตภัณฑ์ถัดไป
3. **[docs/adr/](adr/)** — บันทึกการตัดสินใจเชิงสถาปัตยกรรม (`ADR-001` ถึง `ADR-007`) เช่น Job Queue, Atomic Manifest, Authz Seam, Sigma Evaluation, Store Split
4. **[docs/specs/](specs/)** — สเปกการออกแบบของแต่ละฟีเจอร์ (เช่น `per_product_rules.md`, `universal_ingest.md`, `IAI-14_rbac.md`, `forensic_report.md`, `task_flow.md`)
5. **[docs/gotchas/](gotchas/)** — บันทึกบทเรียนและสาเหตุของบั๊กสำคัญกว่า 100 รายการ (`#01` ถึง `#107`) ช่วยป้องกันการทำบั๊กเดิมซ้ำ
6. **[.claude/](../.claude/)** — ชุด Agent Roles และ Workflow Skills สำหรับใช้ร่วมกับ AI Coding Assistant

### 7.2 การรันสภาพแวดล้อมพัฒนา (Dev Stack)
ใช้ `docker-compose.dev.yml` ซึ่งแยกพอร์ตเป็น `8092` และแยก volume ออกจาก Production (`8091`) พร้อม Hot-Reload เมื่อแก้ไฟล์ใน `app/`:
```bash
# 1. เปิด Backend Dev Container (เข้าผ่าน http://127.0.0.1:8092 เท่านั้นเพื่อไม่ให้ cookie ชนกับ localhost:8091)
docker compose -p forensic-dev -f docker-compose.yml -f docker-compose.dev.yml up -d --build

# 2. เปิด Frontend Dev Server (ในอีก terminal)
cd frontend
npm ci
FA_API=http://127.0.0.1:8092 npm run dev
```

### 7.3 การรันชุดทดสอบก่อน Push ขึ้น GitHub
ระบบมี GitHub Actions CI ([.github/workflows/ci.yml](../.github/workflows/ci.yml)) ตรวจสอบทุกครั้งที่ push/PR ไปยัง `main` ควรรันคำสั่งต่อไปนี้ให้ผ่านก่อนส่งโค้ด:

```bash
# Backend: ตรวจ syntax และรันชุดทดสอบทั้งหมดใน Container (แยก scratch directory ลบเองหลังจบ)
docker exec -w /app forensic-dev-forensic-analyzer-1 python -m compileall -q app tools
docker exec -w /app forensic-dev-forensic-analyzer-1 python tests/run_checks.py

# Frontend: ตรวจ ESLint, Vitest และ Build Production Bundle
cd frontend
npm run lint
npm test
npm run build

# Docker Compose: ตรวจความถูกต้องของไฟล์ compose
docker compose -f docker-compose.yml config -q
docker compose -f docker-compose.yml -f docker-compose.dev.yml config -q
```

---

## 8. การดูแลรักษาและการสำรองข้อมูล (Maintenance Summary)

ดูคำสั่งฉบับเต็มและรายละเอียดการตั้งค่า Reverse Proxy TLS ได้ใน [docs/operations.md](operations.md):
- **ตรวจสอบสุขภาพระบบ:** `GET /api/health` (Liveness), `GET /api/ready` (Readiness), `GET /api/metrics` (Admin เท่านั้น รองรับ `?format=prometheus`)
- **สำรองข้อมูล (`/data` + `/auth` พร้อม SHA-256 manifest):**
  ```bash
  docker exec forensic-analyzer-forensic-analyzer-1 \
    python tools/backup_restore.py backup --out /tmp/fa-backup.tar.gz
  ```
- **ตรวจสอบความสมบูรณ์ของไฟล์สำรอง:**
  ```bash
  python tools/backup_restore.py verify ./backups/fa-backup.tar.gz
  ```
- **ลบเคสที่อัปโหลดซ้ำแบบไบต์ต่อไบต์ภายในลูกค้าเดิม:**
  ```bash
  docker exec forensic-analyzer-forensic-analyzer-1 python tools/prune_cases.py --apply --keep-reviewed
  ```
