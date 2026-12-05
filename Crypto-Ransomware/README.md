# NT334 – Nhóm 4: Điều tra lây nhiễm ransomware trên máy tính

Đồ án môn **NT334 – Pháp chứng kỹ thuật số**, Trường Đại học Công nghệ Thông tin – ĐHQG TP.HCM.

Nhóm đóng vai điều tra viên trước một máy Windows (máy ảo) vừa bị ransomware mã hóa file, và phải trả lời hai câu hỏi:

1. **Có lấy lại được file mà không trả tiền chuộc không?** Khi ransomware đang mã hóa, khóa AES bắt buộc phải nằm trong RAM. Chụp RAM đúng lúc, dò ra khóa, rồi dùng khóa đó giải mã file.
2. **Chuyện gì đã xảy ra, lúc nào, bằng cách nào?** Gom dấu vết từ RAM, ổ đĩa và mạng thành một timeline sự cố.

Phương pháp tái hiện theo bài báo:

> S. R. Davies, R. Macfarlane, W. J. Buchanan (2020). *Evaluation of live forensic techniques in ransomware attack mitigation.* Forensic Science International: Digital Investigation.

## Thành viên

| Thành viên | Mảng chính |
|---|---|
| Ngô Xuân Minh Hoàng (nhóm trưởng) | RAM & khóa AES – Part 1, Part 2 của bài báo |
| Nguyễn Hoàng Khánh Đăng | Đĩa & giải mã file – Part 3, chain of custody, timeline sự cố |
| Nguyễn Hoàng Trung Hải | Lab, mạng & tool tự động |

## Luồng xử lý

```
chạy mẫu trong VM ──► capture.ps1 chụp RAM (.vmem) ──► keyscan ──► keys.json ──┐
        │                                                               ▼
        └──► file bị mã hóa ──► analyze.py (phạm vi) ──────────► decrypt.py ──► file gốc + report.csv
                                                                        ▲
gen_corpus.ps1 / make_manifest.py ──► manifest.csv (SHA-256 gốc) ───────┘

mọi bằng chứng (dump, ảnh đĩa, pcap) ──► hash_evidence.py ──► custody_log.csv
```

Định dạng mọi file truyền giữa các script được quy định trong **[DATA_CONTRACT.md](DATA_CONTRACT.md)**. Muốn đổi định dạng nào thì báo cả nhóm trước khi sửa code.

## Cấu trúc repo

```
.
├── README.md
├── DATA_CONTRACT.md        # hợp đồng dữ liệu giữa các script
├── requirements.txt
├── tools/
│   ├── gen_corpus.ps1      # tạo bộ file mồi quy mô lớn + manifest (chạy trong victim, trước khi nhiễm)
│   ├── capture.ps1         # chụp RAM máy ảo định kỳ qua VMware snapshot (chạy trên máy host)
│   ├── make_manifest.py    # tạo manifest.csv cho bộ file mồi có sẵn
│   ├── aes_schedule.py     # sinh AES key schedule chuẩn Rijndael (nền tảng cho keyscan)
│   ├── keyscan.cpp         # Part 1: dò khóa AES trong dump RAM (bản C++, biên dịch ra keyscan.exe / keyscan)
│   ├── decrypt.py          # Part 3: giải mã file bằng khóa ứng viên
│   ├── analyze.py          # phân tích phạm vi mã hóa toàn corpus (full/partial/untouched + IV + khôi phục)
│   ├── analyze_structure.py# so cấu trúc 1 file gốc/đã khóa/đã giải (size, header, magic, entropy)
│   ├── salvage_tail.py     # cứu file bị hỏng khối cuối (padding) nhưng nội dung còn nguyên
│   └── hash_evidence.py    # chain of custody: hash + ghi log bằng chứng
├── tests/
│   ├── keyholder.py        # sinh test-vector, --hold giữ khóa trong RAM (test keyscan)
│   ├── mock_encrypt.py     # mã hóa giả lập đúng hợp đồng dữ liệu (test decrypt)
│   └── test_decrypt.py     # test cả chuỗi manifest -> mã hóa -> giải mã
├── forms/                  # mẫu phiếu chain of custody (docx để điền, pdf để in)
├── report/                 # báo cáo từng mảng + kết quả thí nghiệm
└── samples/
    ├── plain/              # file mồi gốc (pdf, doc, docx, xls, xlsx, txt, jpg)
    └── encrypted/          # file đã bị mã hóa (*.locked)
```

> **keyscan** là bản C++ (`keyscan.cpp`). Biên dịch một lần rồi dùng file nhị phân:
> ```bash
> g++ -O2 -o keyscan tools/keyscan.cpp        # Linux/Kali -> ./keyscan
> # Windows: g++ -O2 -o tools/keyscan.exe tools/keyscan.cpp
> ```
> `aes_schedule.py` là bản tham chiếu Python của cùng thuật toán (dùng để kiểm chứng FIPS-197), không cần chạy khi điều tra.

## Cài đặt

Cần Python 3.8 trở lên.

```bash
pip install -r requirements.txt
```

`make_manifest.py` và `hash_evidence.py` chỉ dùng thư viện chuẩn. `pycryptodome` dành cho `decrypt.py` và `tests/`. Nếu lệnh `pip` báo "Permission denied" thì dùng `python -m pip install -r requirements.txt`.

Mọi lệnh bên dưới chạy từ thư mục gốc của repo.

**Trên Linux** (đã test trên Ubuntu 26.04, Python 3.14; Windows test trên Python 3.8):

- Gõ `python3` thay cho `python`.
- Ubuntu/Debian bản mới chặn `pip install` vào Python hệ thống, nên cài trong môi trường ảo (thư mục `.venv/` đã có trong `.gitignore`):
  ```bash
  sudo apt install python3-venv
  python3 -m venv .venv && source .venv/bin/activate
  pip install -r requirements.txt
  ```
- Đặt múi giờ `Asia/Ho_Chi_Minh` để log ghi `+07:00` (DATA_CONTRACT.md mục 3).
- Muốn chạy kiểu `./tools/decrypt.py` thì phải `chmod +x`, và file phải lấy qua `git clone` trên Linux. File chép thẳng từ máy Windows còn ký tự xuống dòng CRLF nên dòng shebang sẽ lỗi. Gọi bằng `python3 tools/...` thì không bị ảnh hưởng.
- Tham số `--manifest=` (bỏ trống) viết giống nhau trên cả bash và PowerShell.

## Sử dụng

Chuỗi điều tra đầy đủ gồm 5 bước, mỗi bước một công cụ. Dưới đây theo đúng thứ tự demo NotPetya.

### Bước 1 — Tạo bộ file mồi + manifest (trong victim, trước khi nhiễm)

`gen_corpus.ps1` sinh ~4.600 file quy mô lớn (nhiều thư mục, nhiều đuôi) kèm manifest ground-truth, dùng seed cố định nên lần nào chạy cũng ra bộ **y hệt** (tái tạo được sau mỗi lần revert snapshot). Nó tự copy các file thật trong `demo_bait/` vào corpus để demo có file mở được.

```powershell
# chạy trong VICTIM, lúc máy còn sạch:
powershell -ExecutionPolicy Bypass -File gen_corpus.ps1
powershell -ExecutionPolicy Bypass -File gen_corpus.ps1 -SmallCount 2000 -MedCount 300 -BigCount 20   # bộ nhẹ hơn
```

Nếu đã có sẵn bộ file mồi (không cần sinh mới), dùng `make_manifest.py` để lập manifest:

```bash
python tools/make_manifest.py                              # samples/plain -> manifest.csv
python tools/make_manifest.py --src <thư mục> --out manifest.csv
```

### Bước 2 — Chụp RAM máy ảo (trên máy host)

`capture.ps1` điều khiển VMware `vmrun` chụp toàn bộ RAM máy ảo ra `.vmem` từ bên ngoài (mã độc trong VM không can thiệp được). Chụp 1 ảnh baseline lúc máy sạch, rồi chụp định kỳ sau khi kích hoạt mã độc.

```powershell
$vmx = "C:\...\Win7-VICTIM\Win7-VICTIM.vmx"
# RAM sạch làm nền để trừ khóa hệ thống:
.\tools\capture.ps1 -Vmx $vmx -Count 1 -IntervalSec 30 -NoWait -OutDir C:\evidence\np_baseline
# Sau khi kích hoạt mã độc, chụp 12 lần mỗi 150s (bấm Enter đúng lúc kích hoạt):
.\tools\capture.ps1 -Vmx $vmx -Count 12 -IntervalSec 150 -OutDir C:\evidence\np_run
.\tools\capture.ps1 -Vmx $vmx -DryRun                      # chỉ kiểm tra vmrun/VM/ổ đĩa, không chụp
```

### Bước 3 — Dò khóa AES trong dump (Part 1)

`keyscan` quét dump RAM, tìm vùng nhớ khớp cấu trúc AES key schedule. `--baseline` trừ các khóa đã có trong RAM sạch, chỉ giữ khóa mới do mã độc sinh ra.

```bash
g++ -O2 -o keyscan tools/keyscan.cpp                       # biên dịch 1 lần
# quét 1 dump:
./keyscan dump.vmem --bits 128 --baseline np_baseline/mem_0000s.vmem --out keys.json
# quét cả loạt dump định kỳ:
for f in np_run/mem_*.vmem; do
  b=$(basename "$f" .vmem)
  ./keyscan "$f" --bits 128 --baseline np_baseline/mem_0000s.vmem \
            --source "$b" --scope file --out "np_keys/keys128_$b.json"
done
```

### Bước 4 — Phân tích phạm vi mã hóa (toàn corpus)

`analyze.py` so từng file đã mã hóa với manifest để phân loại (toàn bộ / 1 MiB đầu / không đụng), suy ra IV thật của từng file, và kiểm chứng khôi phục bằng khóa. Cờ ngắn: `-e` thư mục mã hóa, `-m` manifest, `-k` khóa.

```bash
python3 tools/analyze.py -e plain -m manifest_bigrun.csv -k a4e7d6834a63030ac6000f2d8a63a14b
python3 tools/analyze.py -e plain -m manifest_bigrun.csv -k <hex> -j chi_tiet.json   # kèm xuất JSON
```

### Bước 5 — Giải mã file (Part 3)

`decrypt.py` thử các khóa ứng viên, chọn khóa đúng, giải mã và xuất `report.csv`. Cờ ngắn: `-k` khóa, `-i` thư mục mã hóa, `-p` profile, `-m` manifest, `-o` thư mục ra, `-r` report.

```bash
# Có ground truth (profile tự lấy từ file): kiểm tra cả chuỗi, phải khớp SHA-256 100%
python tools/decrypt.py -k ground_truth.json

# Khóa dò được từ RAM (NotPetya = profile overwrite16; naming auto tự nhận "keep")
python tools/decrypt.py -k np_keys/keys128_*.json -i plain -p overwrite16 -m manifest_bigrun.csv -o np_dec

# Giống điều tra thật: không có bản gốc, vá header theo cấu trúc file
python tools/decrypt.py -k keys.json -p overwrite16 -m "" --patch template
```

Kết quả: file gốc trong thư mục `-o` và `report.csv` (DATA_CONTRACT.md mục 8). Lệnh trả exit code 1 nếu còn file chưa giải mã được.

### Công cụ phụ trợ

```bash
# Chụp cận cảnh 1 file để làm bằng chứng cho báo cáo (size/header/magic/entropy 3 phiên bản):
python tools/analyze_structure.py --plain plain --locked np_locked --decrypted np_dec --manifest manifest_bigrun.csv

# Cứu file bị hỏng khối padding cuối nhưng nội dung còn nguyên:
python tools/salvage_tail.py --in file.locked --key <hex> --manifest manifest.csv --out file_cuu
```

Cách chọn khóa đúng trong hàng trăm khóa ứng viên của keyscan:

1. **Lọc bằng padding PKCS7:** chỉ giải mã khối cuối; khóa sai lọt qua khoảng 1/256.
2. **Xác nhận:** có manifest thì so SHA-256. Không có thì kiểm tra cấu trúc: ZIP có end of central directory, PDF có `%%EOF`, JPG kết thúc bằng `FFD9`, TXT là UTF-8 hợp lệ. Không dùng entropy cho docx/xlsx/jpg, vì các định dạng này vốn đã nén nên entropy cao ngay cả khi giải mã đúng.
3. **Ưu tiên khóa đã đúng ở file khác** (cả lô dùng chung một khóa). File lớn xử lý trước. File gốc ≤ 16 byte ở `overwrite16` không còn dữ liệu để kiểm chứng, nên chỉ nhận khóa đã đúng ở file khác.

Vá 16 byte đầu bị mất ở profile `overwrite16` (`--patch template`, không cần bản gốc):

| Loại file | Cách vá | Kết quả |
|---|---|---|
| docx, xlsx | Chép lại các trường của local header từ central directory ở cuối file | Trùng bản gốc từng byte |
| doc, xls | Magic OLE + CLSID (luôn bằng 0 theo đặc tả MS-CFB) | Trùng bản gốc từng byte |
| pdf, jpg | Header mẫu 16 byte | Mở được, hash có thể lệch |
| txt | Không vá được | Mất 16 byte đầu |

### Chạy test

```bash
python -m unittest discover -s tests -v
```

Test dựng bộ file mồi giả (docx/xlsx là ZIP thật, doc/xls có header OLE chuẩn), mã hóa bằng `tests/mock_encrypt.py` rồi giải mã lại. Các trường hợp được test: hai profile, AES-256, khóa thật lẫn trong 300 khóa rác, chỉ có khóa rác, chọn sai profile.

### Chain of custody

Mỗi lần thu một bằng chứng thì ghi lại hash. Một bằng chứng có thể gồm nhiều file, ví dụ một lần chụp RAM bằng VMware tạo ra cả `.vmem` và `.vmsn`:

```bash
python tools/hash_evidence.py acquire mem_0030s.vmem mem_0030s.vmsn \
    --collector "Khánh Đăng" --desc "Dump RAM giây 30, lần chạy prepend #1"
```

Trước khi phân tích, hoặc khi giao bằng chứng cho người khác, kiểm tra lại hash. Lệnh trả exit code 1 nếu file đã bị thay đổi:

```bash
python tools/hash_evidence.py verify --id E001 --collector "Minh Hoàng"
python tools/hash_evidence.py verify --id E001 --collector "Khánh Đăng" \
    --action transferred --desc "Giao cho Minh Hoàng qua ổ chung"

# trên máy khác, bằng chứng nằm ở thư mục khác lúc thu:
python tools/hash_evidence.py verify --id E001 --collector "Minh Hoàng" --base Z:/evidence

python tools/hash_evidence.py list     # tóm tắt các bằng chứng
```

`custody_log.csv` chỉ được ghi thêm dòng, không sửa hay xóa dòng cũ.

Song song với log, mỗi bằng chứng có một **phiếu chain of custody** ([forms/PhieuChainOfCustody.docx](forms/PhieuChainOfCustody.docx)): mã bằng chứng, hash, lịch sử giao nhận, chữ ký. Mã bằng chứng trên phiếu phải trùng `evidence_id` trong log.

## Tiến độ

| Thành phần | Người phụ trách | Trạng thái |
|---|---|---|
| `DATA_CONTRACT.md` | Khánh Đăng, Minh Hoàng | Xong (v1) |
| `tools/make_manifest.py` | Khánh Đăng | Xong |
| `tools/hash_evidence.py` | Khánh Đăng | Xong |
| `tools/decrypt.py` – profile `prepend`, `overwrite16`, `custom` | Khánh Đăng | Xong, đã chạy trên dump thật NotPetya |
| `decrypt.py` – profile `phobos` | Khánh Đăng | Chưa làm (chờ đặc tả, DATA_CONTRACT.md mục 6.3) |
| `tools/aes_schedule.py` – sinh AES key schedule (verify FIPS-197) | Minh Hoàng | Xong |
| `tools/keyscan.cpp` – dò khóa AES trong dump (bản C++) | Minh Hoàng | Xong (known-answer test PASS) |
| `tools/analyze.py` – phân tích phạm vi mã hóa toàn corpus | Minh Hoàng | Xong |
| `tools/analyze_structure.py`, `tools/salvage_tail.py` – công cụ phụ trợ bằng chứng | Minh Hoàng | Xong |
| `tests/keyholder.py` – sinh test-vector, `--hold` giữ khóa trong RAM | Minh Hoàng | Xong |
| `tools/gen_corpus.ps1` – sinh bộ file mồi quy mô lớn + manifest | Trung Hải | Xong |
| `tools/capture.ps1` – chụp RAM máy ảo định kỳ (VMware snapshot) | Trung Hải | Xong |

## Quy tắc an toàn

- Mẫu ransomware chỉ chạy trong máy ảo cô lập. Tắt mạng máy host trong lúc chạy mẫu. Không mở mẫu trên máy cá nhân.
- **Mẫu ransomware thật không bao giờ đưa lên repo** (kể cả nhánh riêng). Chỉ lưu dạng nén có mật khẩu ở nơi lưu riêng của nhóm.
- Dump RAM, ảnh đĩa và pcap không đưa lên git vì quá nặng. Chúng nằm ở nơi lưu chung; `custody_log.csv` ghi đường dẫn và hash của từng file. `.gitignore` đã chặn sẵn các đuôi file này.
- Chỉ đưa vào `samples/plain/` những file mồi không chứa dữ liệu cá nhân.
