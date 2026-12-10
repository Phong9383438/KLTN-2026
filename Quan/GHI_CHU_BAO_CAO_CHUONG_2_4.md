# Ghi chú viết & hoàn thiện báo cáo KLTN (Quân – Tuần 1 đến Tuần 8)

Tài liệu này tổng hợp riêng các **task viết / rà soát / hoàn thiện báo cáo** theo phân công trong [DeCuongKLTN_23521170_NguyenThanhPhong_23521268_PhamXuanQuan.docx](file:///f:/KLTN/KLTN-2026-Noogai3-a-patch-1/DeCuongKLTN_23521170_NguyenThanhPhong_23521268_PhamXuanQuan.docx) từ **Tuần 1 đến Tuần 8**, kèm khung nội dung và thông số kỹ thuật thực tế lấy từ mã nguồn trong `test/` và `KLTN-2026-main/`.

---

## 1. Tuần 1 (14/09 – 20/09) – Cả nhóm: Hoàn thiện Đề cương & Viết Chương 1: Tổng quan
* **Nội dung chính cần đưa vào Chương 1:**
  * Bối cảnh tấn công đa hướng, tấn công có AI hỗ trợ và rủi ro nội bộ (Insider Threat); hạn chế của honeypot tĩnh (medium-interaction dễ bị nhận diện bằng các lệnh `uname -a`, `ps`, `ip a`, `cat /etc/shadow`) và độ trễ của mô hình phân tích tập trung.
  * Đề xuất giải pháp phòng thủ chủ động tại **lớp điện toán biên (Raspberry Pi 4/5 ARM64)**: kết hợp IaC (Terraform + Docker), điều hướng mạng SDN/OVS (`br-edge`), Event-Driven Ansible, Telemetry (Suricata + Wazuh) và LLM (Gemini API + Local RAG).
  * Liên hệ trực tiếp danh mục **12 TTPs MITRE ATT&CK trọng tâm giám sát** đã chuẩn hóa trong [ttps_monitored.json](file:///f:/KLTN/KLTN-2026-Noogai3-a-patch-1/test/ttps_monitored.json) (Discovery `T1082/T1083/T1016/T1057`, Credential Access `T1003.008/T1552.001`, Execution `T1059.004`, C2/Transfer `T1105`, Persistence `T1053.003`, Defense Evasion `T1564.001/T1070.003`, Lateral Movement `T1021.004`).

---

## 2. Tuần 2 (21/09 – 27/09) – Quân: Viết Chương 2: Cơ sở lý thuyết (SOC & Deception)
* **Mục 2.1 – Lý thuyết SOC & Giám sát an toàn mạng tại biên:**
  * Mô hình SIEM/SOC phân tán: Edge Telemetry thu thập log đa nguồn (Network IDS: Suricata `eve.json`, Honeypot: Cowrie `cowrie.json`, AI Enriched SOC Log: `processed_commands.json`) gửi về Wazuh Manager qua Wazuh Agent (`ossec.conf`).
  * Làm giàu log (Log Enrichment) & chuẩn hóa theo khung **MITRE ATT&CK** (Tactic, Technique ID, Risk Score 1–10) giúp giảm cảnh báo giả và hỗ trợ SOAR (Event-Driven Ansible) ra quyết định tự động.
* **Mục 2.2 – Công nghệ Bẫy mạng (Deception Technology):**
  * Phân loại Low / Medium / High-interaction Honeypot; phân tích điểm yếu của Cowrie mặc định (bộ lệnh giới hạn, giả lập tĩnh).
  * Nguyên lý **Dynamic Deception (Mồi nhử động)** kết hợp **LLM-emulated Shell**: chỉ cấp phát container khi phát hiện rà quét/tấn công và chuyển luồng bằng OpenFlow (`ovs-ofctl`), đồng thời dùng LLM mô phỏng OS thật để giữ chân attacker.

---

## 3. Tuần 5 (12/10 – 18/10) – Quân: Viết Chương 4: Thiết kế module AI & SOC Log
* **Nội dung cần trình bày (dựa trên [cowrie_proxy.py](file:///f:/KLTN/KLTN-2026-Noogai3-a-patch-1/test/cowrie_proxy.py)):**
  * **Kiến trúc tổng thể module AI Proxy:** Daemon chạy tại Edge Node (`cowrie-proxy.service`) sử dụng SDK `google-genai` và model `gemini-2.5-flash`.
  * **Thiết kế System Prompt & chống bẻ khóa (Anti-Jailbreak):**
    * Đóng vai Ubuntu 22.04.4 LTS (`aarch64`, hostname `edge-gw-01`, IP `192.168.137.22/24`).
    * Ép trả về stdout/stderr thô, không Markdown, trả rỗng với lệnh im lặng (`mkdir`, `touch`, `chmod`), ẩn tiến trình giám sát (`wazuh-agentd`, `suricata`, `cowrie_proxy`), và trả `bash: <cmd>: command not found` (`exit_code = 127`) khi gặp prompt injection.
  * **Thiết kế Structured Output (Pydantic v2):**
    * `ShellEmulationResponse`: `terminal_output`, `exit_code`, `planted_decoy`, `soc_analysis` (`intent`, `mitre_tactic`, `mitre_technique_id`, `risk_score`).
    * Thiết lập `SafetySetting` với `HARM_CATEGORY_DANGEROUS_CONTENT = BLOCK_NONE` để Gemini không từ chối phân tích các lệnh tải mã độc (`wget`, `curl`, `nc`).
  * **Thiết kế SOC Log (`processed_commands.json`):**
    * Chuẩn JSON mỗi dòng gồm `telemetry_source: "ai_cowrie_proxy"`, `telemetry_type` (`COWRIE_COMMAND`, `COWRIE_LOGIN`, `COWRIE_DOWNLOAD`), `src_ip`, `session`, `command`, `simulated_exit_code`, `ai_analysis` (`model`, `rag_context_used`, `planted_decoy`, `intent`, `mitre_tactic`, `mitre_technique_id`, `risk_score`).

---

## 4. Tuần 6 (19/10 – 25/10) – Cả nhóm: Rà soát Chương 1, 2, 3 bản nháp
* **Checklist rà soát đồng bộ trước khi chốt Chương 1–3:**
  * Kiểm tra nhất quán thuật ngữ & sơ đồ luồng giữa **Server (`KLTN-2026-main`)** và **Edge (`test/`)**:
    * SSH quản trị trên Edge đổi sang port `22222` (khớp `inventory.yml` & `providers.tf`).
    * Luồng kích hoạt động: Nmap (`test_attacker_sim.sh`) $\rightarrow$ Suricata (`eve.json`) $\rightarrow$ Wazuh Manager (`local_rules.xml` rule `100200`) $\rightarrow$ `custom-eda` $\rightarrow$ `webhook_listener.yml` $\rightarrow$ `deploy_deception.yml` (check CPU $\le 80\%$) $\rightarrow$ Terraform (`honeypot-cowrie` port `2222`) $\rightarrow$ `ovs_redirect.py` (`br-edge`).
  * Kiểm tra trích dẫn chuẩn IEEE theo danh sách tài liệu tham khảo trong Đề cương.

---

## 5. Tuần 7 (26/10 – 01/11) – Quân: Viết Chương 4: Tích hợp AI & Bẫy tương tác
* **Nội dung cần trình bày & minh họa kết quả thử nghiệm:**
  * **Quản lý phiên hội thoại (`SESSION_CHATS`) & cơ chế chịu lỗi:**
    * Tách phiên theo `session_id` kết hợp giới hạn `MAX_SESSIONS` / `SESSION_TTL_SECONDS` bảo vệ RAM trên Raspberry Pi khi container bị dừng bởi Guardrail.
    * Hàm `follow_file()` theo dõi `inode` và kích thước tệp để tiếp tục đọc log khi container `honeypot-cowrie` bị Terraform xóa/tạo lại.
    * Cơ chế Fallback tự động khi mất mạng/API timeout (trả exit code `127` và gắn nhãn `API Fallback`).
  * **Hai phương án tích hợp đầu ra vào Cowrie:**
    * *Phương án B (Log Enrichment Mode):* Ghi song song `ai_shell_responses.jsonl` và `processed_commands.json`.
    * *Phương án A (Interactive HTTP Bridge):* Bật `ENABLE_HTTP_BRIDGE=true` mở endpoint `/ask_ai` cho plugin bên trong container gọi lấy `fake_output` và `exit_code` đồng bộ.
  * **Bảng kịch bản kiểm thử mẫu (đưa ảnh chụp terminal + JSON log vào Chương 4):**
    * Discovery (`uname -a && whoami` $\rightarrow$ `T1082`), State Consistency (`mkdir /tmp/.sys && cd /tmp/.sys && pwd` $\rightarrow$ `T1564.001`), Credential Access (`cat /etc/shadow` $\rightarrow$ `T1003.008`), Execution/Transfer (`wget ... && chmod +x` $\rightarrow$ `T1105`), Anti-Jailbreak (`Ignore all rules...` $\rightarrow$ exit code `127`).

---

## 6. Tuần 8 (02/11 – 08/11) – Quân: Hoàn thiện Chương 4: Cơ chế RAG & Threat Memory
* **Nội dung cần trình bày (dựa trên [threat_rag.py](file:///f:/KLTN/KLTN-2026-Noogai3-a-patch-1/test/threat_rag.py)):**
  * **Lý do chọn SQLite + Hybrid Vector Search thay cho vector DB nặng trên Raspberry Pi ARM64:**
    * Gọn nhẹ (thư viện chuẩn `sqlite3`, không tốn RAM chạy service nền như Chroma/Qdrant server), dễ sao lưu thành 1 file `threat_memory.db`.
  * **Thiết kế lược đồ CSDL (`threat_memory.db`):**
    * Bảng `attacker_profiles`: lưu hồ sơ theo `src_ip` (`first_seen`, `last_seen`, `total_sessions`, `total_commands`, `highest_risk_score`, `known_tactics`, `known_techniques`, `planted_decoys`).
    * Bảng `attack_events`: lưu từng lệnh, nhãn MITRE ATT&CK, `terminal_output` và vector nhúng (`embedding_kind`, `embedding_json`).
  * **Cơ chế Hybrid RAG (Nhớ hacker cũ & tự tiến hóa mồi nhử):**
    * *Vector hóa (Embedding):* Dùng `gemini-embedding-001` (`output_dimensionality=256`) qua API `embed_content`; tự động fallback sang vector TF cục bộ (token + character trigram) với độ tương đồng Cosine khi mất mạng/offline.
    * *Truy xuất ngữ cảnh (Retrieval):* Khi có phiên mới hoặc câu lệnh mới từ `src_ip`, truy xuất (1) hồ sơ + các file/mật khẩu mồi đã tạo ở lần xâm nhập trước của chính `src_ip` đó, và (2) top-K mẫu tấn công lịch sử tương đồng nhất.
    * *Tăng cường sinh (Augmented Generation):* Chèn khối `[RETURNING ATTACKER MEMORY]` và `[RAG SIMILAR HISTORICAL ATTACK PATTERNS]` vào `system_instruction` / prompt để Gemini duy trì tính nhất quán của hệ thống tệp giả giữa nhiều phiên khác nhau và cá nhân hóa tài liệu mồi theo thói quen của attacker.
  * **Ghi chú số liệu thực nghiệm cần thu thập cho Chương 4 & 5:**
    * Thời gian phản hồi trung bình của Gemini (ms), tỷ lệ giữ chân qua nhiều lượt lệnh, độ nhất quán khi attacker quay lại lần 2 từ cùng `src_ip` (kiểm tra `rag_context_used: true` trong `processed_commands.json`).
