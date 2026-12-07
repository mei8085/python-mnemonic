# 语言名直达词表加载器的安全评估（wordlist-language-loading）

- 评估对象：本仓库 `src/mnemonic/mnemonic.py`（python-mnemonic，HEAD `b57a5ad`，运行时 Python 3.12.3）
- 威胁场景：钱包服务开户接口把请求参数中的语言名**原样**传给助记词生成器挑选词表（`Mnemonic(language=<请求参数>)`，未传 `wordlist=`）；同一主机上存在一个允许用户上传文本附件的目录。
- 评估方式：静态走查加载逻辑 + 在 `/tmp/wl-audit/` 搭建受控实验环境（模拟上传目录、畸形词表、权限/编码/符号链接各种状态）实测验证，实验脚本与输出见文末「验证记录」。仓库自带 7 个单元测试全部通过。
- 结论性质：仓库内只有库代码，没有钱包服务代码；凡涉及服务端如何回传错误、上传文件如何命名/授权的部分，本文按题设的集成方式评估，并明确列出链条闭合所需的条件。

---

## 0. 结论摘要

1. **语言名不是一个被校验的枚举值，而是被直接拼进文件路径**（`src/mnemonic/mnemonic.py:61`）：
   `os.path.join(os.path.dirname(__file__), f"wordlist/{language}.txt")`。
   传入 `../../` 序列即可逃出包内 `wordlist/` 目录，把加载目标引向主机上**任意以 `.txt` 结尾、且服务进程可读的文件**——包括同机用户上传目录里的文本附件。实测用穿越载荷成功加载了 `/tmp/wl-audit/uploads/` 下的攻击者词表。
2. **词表被接受的唯一硬条件是“读出的行数恰好等于 2048”**（`mnemonic.py:68-69`）。文件还必须是存在的常规文件（跟随符号链接）、服务账号可读、严格 UTF-8。代码**不校验**词的唯一性、非空、字符集、顺序、BIP39 合规性、校验和或完整性哈希；2048 行全部重复同一个词也会被接受（实测）。
3. **不同失败结果构成文件系统探测预言机**：`Language not detected`（路径不存在/非常规文件/父目录不可搜索）、`Wordlist must contain 2048 words.`（存在可读 UTF-8 但行数≠2048）、`UnicodeDecodeError`（存在可读但非 UTF-8）、`PermissionError`（文件存在但不可读，异常消息还带回完整路径）以及“成功并返回恢复短语”之间的差异，可让调用方枚举和分类任意 `*.txt` 路径的存在性、文件类型、可读性、编码与行数特征。若服务把异常类型/消息映射成不同 HTTP 结果，该预言机可远程利用；即使统一报错，“成功 vs 失败”仍是信号。
4. **加载攻击者自备词表后，发给新用户的恢复短语及其钱包种子被攻击者控制**：
   - 短语的 12 个词完全取自攻击者定义的 `索引→词` 映射；换序但仍是英文词的词表会让短语在标准 BIP39 钱包中校验失败（实测 `Mnemonic("english").check(phrase) is False`，`to_entropy` 抛 `Failed checksum`），用户无法在任何标准钱包恢复资产。
   - 重复/塌缩词表会抹掉随机熵在短语中的信息量：2048 行全为同一个词时，**所有新用户拿到完全相同的 12 词短语**（实测 5 次生成 5/5 相同），空 BIP39 passphrase 下所有账户派生同一种子与主密钥，攻击者离线即可算出并 sweeping；只用 2 个词填充 2048 槽位时，全部短语空间只有 `2^12=4096` 个种子，可完整枚举（实测 4096 个不同种子）。
   - 攻击者持有词表即可对任何已知短语反演索引、复现服务端 `PBKDF2-HMAC-SHA512` 种子（实测反演熵一致、种子一致）。
   - 库自身的逆解在重复词下因 `list.index` 取首个匹配而破坏往返（实测 `Failed checksum`），可导致服务内校验/恢复流程断裂、资金锁定。
5. **收紧方式**：把 `language` 退回“逻辑名”语义——服务边界用内置 12 语种白名单 + 服务端配置的自定义别名注册表（或库新增的受控 `wordlist_path=`），拒绝一切路径字符；自定义词表继续使用库已有的 `wordlist=[...]` 显式参数（自定义日文词表可同时传 `language="japanese"` 保留全角空格分隔符）；再加词表内容校验、错误归一化和上传目录权限隔离。所建议的选择器代码已实测：8 个攻击载荷全部被拒，12 个内置语种、注册自定义别名、显式 `wordlist=` 三种合法用法全部正常。

**风险定级：在题设集成方式下为高危（远程、可批量、直接关系资金安全）。** 利用前提是攻击者能在同机上传一个满足条件的 `.txt` 附件且钱包服务账号对其有读权限；但路径穿越本身不依赖上传功能，任何服务账号可读的 `.txt` 文件都在可达范围内。

---

## 1. 现有加载逻辑与调用链

`Mnemonic.__init__`（`src/mnemonic/mnemonic.py:56-73`）的关键分支：

```python
def __init__(self, language: str = "english", wordlist: list[str] | None = None):
    self.radix = 2048
    self.language = language

    if wordlist is None:
        d = os.path.join(os.path.dirname(__file__), f"wordlist/{language}.txt")   # line 61
        if os.path.exists(d) and os.path.isfile(d):                                # line 62
            with open(d, "r", encoding="utf-8") as f:                              # line 63
                wordlist = [w.strip() for w in f.readlines()]                      # line 64
        else:
            raise ConfigurationError("Language not detected")                       # line 66

    if len(wordlist) != self.radix:                                                 # line 68
        raise ConfigurationError(f"Wordlist must contain {self.radix} words.")      # line 69

    self.wordlist = wordlist
    # Japanese must be joined by ideographic space
    self.delimiter = "　" if language == "japanese" else " "                     # line 73
```

下游生成与派生链（开户接口必然经过的环节）：

- `Mnemonic.generate(strength=128)` → `secrets.token_bytes(16)` 产生 128 位随机熵（`mnemonic.py:150`）；
- `to_mnemonic(data)` 把“熵 + SHA256 前 4 位校验和”切成 12 个 11 位索引，逐个取 `self.wordlist[idx]`，用 `self.delimiter` 拼接（`mnemonic.py:196-210`，取词在 `:209`）；
- `Mnemonic.to_seed(mnemonic, passphrase)` 对 **NFKD 归一化后的短语字符串**做 `PBKDF2-HMAC-SHA512`（2048 轮，salt 为 `"mnemonic"+passphrase`）取 64 字节种子（`mnemonic.py:246-256`）；
- `Mnemonic.to_hd_master_key(seed)` 由种子生成 BIP32 主私钥 xprv（`mnemonic.py:258-282`）。

也就是说：**种子是短语文本的函数，而短语文本是 `language` 所选文件内容的函数。** 加载器对文件内容的任何宽松，都会沿这条链直达用户钱包密钥。

内置语种由 `list_languages()` 从包内 `wordlist/` 目录列举 `*.txt`（`mnemonic.py:75-81`），实测为 12 个：

```
english, korean, french, turkish, italian, russian, japanese,
czech, portuguese, chinese_simplified, spanish, chinese_traditional
```

仓库内所有 `Mnemonic(...)` 调用点（`tests/test_mnemonic.py`、`tools/generate_vectors.py`、CLI main）都只传这些固定名；**危险不在库内调用，而在服务端把外部输入直接填入 `language`**。

---

## 2. 语言名能把加载引向哪些文件

### 2.1 普通语言名：包内词表目录

当 `language` 是不含路径分隔符的普通字符串时，目标固定为：

```
<mnemonic 包目录>/wordlist/<language>.txt
```

- 源码树布局下 `<包目录>` = `/srv/fb2/mei8085/0918-python-mnemonic-5-0e24ff44/src/mnemonic/`；
- 以 wheel/sdist 安装后通常是 `<site-packages>/mnemonic/`（`__file__` 决定，见 `mnemonic.py:61` 的 `os.path.dirname(__file__)`）。

传 `english` 等 12 个名字命中自带词表；传任意其他名字（如 `no_such_language_xx`）指向该目录下不存在的文件 → `ConfigurationError("Language not detected")`。注意：加载逻辑并不用 `list_languages()` 做白名单校验，所以**任何被放进包内 `wordlist/` 目录的 `*.txt`（例如随部署额外投放的词表）都会被按名加载**。

### 2.2 `../` 穿越：主机上任意 `*.txt` 文件

拼接发生在 f-string 内：`f"wordlist/{language}.txt"`，随后只做一次 `os.path.join`，**没有任何规范化、根目录约束或字符校验**。`language` 中的 `../` 会原样进入路径并在文件系统解析时逐级上跳。实测（载荷中放 8 个 `../`，多余的在根目录停留）：

```
language = '../../../../../../../../tmp/wl-audit/uploads/evil_collapse'
拼接路径 = .../src/mnemonic/wordlist/../../../../../../../../tmp/wl-audit/uploads/evil_collapse.txt
normpath = /tmp/wl-audit/uploads/evil_collapse.txt
结果     = ACCEPTED len=2048 first='attacker-word' last='attacker-word'
```

换成安装布局（`/usr/local/lib/python3.12/site-packages/mnemonic/wordlist/` 之类）只改变需要的 `../` 层数；用足够长的 `../` 串总能回到根目录再下钻到任意绝对路径。因此可达集合是：

> **服务进程有权限遍历到、且路径最后一段以 `.txt` 结尾的任意常规文件（或指向这类文件的符号链接）。**

两个容易误判的细节，均已实测：

- **前导 `/` 不能直接变成绝对路径重置**。若 `language="/tmp/wl-audit/uploads/evil_collapse"`，插值结果是 `wordlist//tmp/wl-audit/uploads/evil_collapse.txt`（第二段以 `wordlist/` 开头，不是绝对路径），实际解析为 `<包目录>/wordlist/tmp/wl-audit/uploads/evil_collapse.txt`，不存在 → `Language not detected`。真正的逃逸向量是 `../`。
- **硬编码后缀 `.txt` 无法通过 NUL 截断或其他技巧去掉**（Python 3 路径层拒绝/归一 NUL；实测 `english\x00` 在 Python 3.12.3 下使 `os.path.exists/isfile` 返回 False，最终报 `Language not detected`；其他运行时可能抛 `ValueError: embedded null byte`，同样是可区分的异常）。所以穿越目标必须是一个名字以 `.txt` 结尾的路径。

### 2.3 符号链接

`os.path.isfile` 与 `os.path.exists` 都**跟随符号链接**。实测上传目录中 `link.txt -> evil_reversed.txt`，用 `.../uploads/link` 作为语言名同样 `ACCEPTED`。因此即便上传目录里的文件本身不是词表，只要攻击者能放置一个指向任意可读 `.txt` 的符号链接（或上传功能保留符号链接——通常不会，但目录内若有其他链接机制则需考虑），也可借助加载器跟随。

### 2.4 针对“同机文本附件目录”的具体链路

设附件目录为 `/var/app/uploads/`（示例），钱包服务以用户 `wallet` 运行。攻击载荷形如：

```
language = "../../../../../../../../var/app/uploads/<附件存储名去掉 .txt 的部分>"
```

加载器实际打开 `/var/app/uploads/<附件存储名>.txt`。链条闭合需要同时满足：

1. 附件以 `.txt` 结尾的名字落盘（上传接口允许文本附件保留/选择 `.txt` 文件名，或存储名由原名派生且保留扩展名）；若上传系统把文件重命名为无扩展名 UUID（如 `uploads/2026/12/<uuid>.bin`），则**不能直接**按存储名命中——但仍可探测该目录下其他 `*.txt`，或利用任何保留 `.txt` 的附件/元数据文件；
2. 钱包服务账号对附件文件及沿途目录有读/遍历权限（同机常见部署下附件目录对服务账号可读，或文件权限为 `0644`、目录 `0755`）；
3. 附件内容是合法 UTF-8 且按行拆分后恰好 2048 条（攻击者可精确构造，见第 3 节）；
4. 开户接口把该参数传入 `Mnemonic(language=...)` 且未做白名单/字符校验（题设已给定）。

攻击者甚至不需要知道包目录的绝对深度：发一串足够长的 `../` 加候选路径即可。

---

## 3. 文件被当作词表接受的条件

按 `mnemonic.py:62-69` 的判定顺序，一个路径要成为 `self.wordlist`，必须**依次**满足：

| # | 条件 | 代码依据 | 不满足时的观测结果 |
|---|------|----------|--------------------|
| 1 | `os.path.exists(d)` 为真：路径存在、符号链接未断、沿途目录可遍历（`exists` 吞掉 `OSError` 返回 False；实测父目录设 `000` 时 `exists/isfile` 均为 False） | `:62` | `ConfigurationError: Language not detected` |
| 2 | `os.path.isfile(d)` 为真：解析符号链接后是**常规文件**。目录、FIFO、socket、设备节点均为 False（实测名为 `adir.txt` 的目录 → `Language not detected`） | `:62` | 同上 |
| 3 | 进程有权以读方式打开（`open(..., "r")`）。文件存在但无读权限时 `isfile` 仍为 True（stat 只需父目录遍历权），`open` 抛 `PermissionError`（实测 `mode=000` 文件 → `PermissionError: [Errno 13] Permission denied: ...`） | `:63` | `PermissionError`（未捕获则成为 500 类响应） |
| 4 | 内容可按严格 UTF-8 解码。实测含 `\xff` 字节的文件 → `UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff ...` | `:63-64` | `UnicodeDecodeError`（`ValueError` 子类） |
| 5 | `[w.strip() for w in f.readlines()]` 的长度 **恰好等于 2048** | `:64,68-69` | `ConfigurationError: Wordlist must contain 2048 words.` |

关于第 5 条的行计数语义（均实测）：

- `readlines()` 按换行切分：2048 行、末行**有或没有**结尾换行都算 2048 条（无尾换行的 `w0000..w2047` 文件被接受）；
- CRLF 行尾同样按行切分，`strip()` 去掉 `\r`，CRLF 文件被接受且词条干净；
- **任何额外空行都会改变计数**：2048 个词后再多一个空行（内容以 `\n\n` 结尾）得到 2049 条（末尾是空字符串 `""`），被拒；文件中部有空行同理；
- `strip()` 会去掉每行首尾所有 Unicode 空白（含空格、制表符、`\r`、日文全角空格 `　` 等），所以带缩进/填充空白的行不影响词条内容。

**通过第 1–5 条之后没有任何内容质量闸门**：

- 不要求 2048 个词互不相同（实测 2048 行全为 `attacker-word` → `ACCEPTED`）；
- 不要求非空（空行 strip 后是 `""`，只要总数凑够即可进入列表）；
- 不限制词长、字符集、脚本（英文/假名/汉字/任意字符串都行）；
- 不校验词序是否符合任何 BIP39 词表、不做校验和/签名/哈希固定；
- 加载时**只做 `strip()`，不做 NFKD 归一化**。库内 `normalize_string()` 的 NFKD（`:83-92`）只用于查询时的输入词（`:168`）和种子派生的短语/口令（`:248-249`），并未施加到文件词条上（最近一次提交 `b57a5ad` 的信息是“normalize the words in the wordlist according to NFKD”，但当前代码加载分支仍是 `w.strip()`；`tests/test_mnemonic.py:95-120` 的 NFKD 测试也只覆盖 `to_seed` 的字符串归一化）。这意味着投毒词表还可以利用 NFC/NFD 形态差异做更隐蔽的构造，但对主攻击链不是必需的。

加载成功后，`language` 字符串本身只在一处继续影响行为：`:73` 用**精确相等** `language == "japanese"` 决定拼接分隔符是全角空格还是普通空格。穿越载荷不可能恰好等于 `"japanese"`（否则路径里没有穿越成分），所以投毒短语默认用空格连接。

---

## 4. 不同失败结果 = 文件系统探测预言机

由于构造函数对“路径状态”的不同阶段抛出**不同类型/不同消息**的异常，而开户接口通常会把构造失败转化为可观测的接口结果（不同状态码、错误码或直接回显 `str(exc)`），调用方可以把 `language` 当作一个带穿越能力的文件探测原语。实测矩阵：

| 调用方看到的库级结果 | 触发该结果的文件系统状态 | 调用方由此可推断 |
|---|---|---|
| **构造成功，开户继续，返回恢复短语**（HTTP 200 体含助记词） | 目标是存在的常规文件（链接已解析）、服务账号可读、合法 UTF-8、strip 后恰好 2048 行 | 路径存在且是“合格词表”；返回的 12 个词还是该文件随机位置的内容采样（见 4.2） |
| `ConfigurationError: Language not detected` | 路径不存在；**或**存在但不是常规文件（目录/FIFO/socket/设备）；**或**沿途某级目录不可搜索（`exists/isfile` 吞掉 `OSError`）；断链符号链接；本环境下的 NUL 路径 | 目标路径“不可作为常规文件打开”——与 `ENOENT` 合并，无法进一步区分，但足以做存在性二分 |
| `ConfigurationError: Wordlist must contain 2048 words.` | 目标是存在的常规文件、可读、UTF-8 合法，但行数 ≠ 2048（含空行/换行计数差异） | 确认该 `*.txt` **存在、是常规文件、服务可读、是文本**，且行数不是 2048 |
| `UnicodeDecodeError: ... can't decode byte ...`（若服务未捕获则为 500） | 目标存在、常规、可读，但字节不是合法 UTF-8（二进制/其他编码） | 确认文件存在且可读，但内容不是 UTF-8 文本 |
| `PermissionError: [Errno 13] Permission denied: '<拼接后的完整路径>'` | 目标存在、是常规文件且 stat 成功，但 `open` 读被拒（文件权限/ACL） | 确认文件存在及其路径字符串；异常消息直接回显带 `..` 的路径结构，便于校准穿越深度 |
| 其他 `OSError`/`ValueError`（NUL、竞态等） | 罕见 I/O 或路径非法情形 | 进一步区分输入是否触达底层路径层 |

### 4.1 预言机的探测覆盖面

把 `language` 构造成 `<足够的 ../> + 候选路径`，后缀 `.txt` 由加载器强制追加，调用方即可对**文件系统命名空间中所有以 `.txt` 结尾、且钱包服务账号可达的路径**做分类探测：

- 枚举/确认上传目录中附件的实际存储名与扩展名（验证攻击链第 1 个条件）；
- 探测主机上其他词表文件、导出的文本、配置/日志类 `.txt` 是否存在、是否可读、是否恰好 2048 行（若是，可直接被加载利用）；
- 区分“不存在”与“存在但不可读/非文本/行数不符”，为后续利用选择目标；
- 通过 `PermissionError` 消息中的路径回显校准 `../` 层数和部署基目录。

即使服务端把所有构造异常都兜成同一个 4xx 通用错误，**“成功返回短语”与“失败”的二分仍然存在**：攻击者可以用自己上传的已知文件做带外确认（看到自己词表里的词出现在短语中即证明加载命中），也可以对候选路径跑“是否存在 2048 行文本词表”的探测。只有在服务端对 `Mnemonic` 构造与生成全程做统一错误处理、且成功路径不回显可区分信息时，预言机才被削弱。

### 4.2 成功加载未知文件时的内容片段泄漏（附加信道）

成功加载一个攻击者**不掌握内容**的 2048 行文件后，开户接口返回的恢复短语包含 12 个 `wordlist[随机索引]` 词条。每次开户使用新的 `secrets.token_bytes`，索引在 0..2047 上近似均匀；重复发起请求可从返回短语中收集该文件的大量词条样本（对公开词表可直接识别是哪种语言/哪个版本，对私有 `.txt` 可逐步采集词汇）。这不是任意文件读（拿不到索引位置、拿不到完整内容），但构成一条从“被加载文件”到“远程调用方”的低频内容信道。

---

## 5. 投毒词表对恢复短语与钱包种子的影响（实测）

以下结果来自 `/tmp/wl-audit/demo_impact.py`，通过穿越载荷让库加载攻击者词表，再走与开户接口相同的 `generate → to_mnemonic → to_seed → to_hd_master_key` 链路。

### 5.1 攻击前提

攻击者通过文本附件上传一个自制 `*.txt`（2048 行 UTF-8），并在开户请求的 `language` 中用穿越路径指向它，使服务端构造出的 `Mnemonic` 实例 `self.wordlist` 就是该文件。此后**所有使用该 `language` 值开户的新用户**都在攻击者词表下生成恢复短语。攻击者完全掌握 `索引 → 词` 映射（文件是他写的）。

### 5.2 影响一：短语不再是 BIP39 标准助记词，跨钱包不可恢复

即使攻击者“守规矩”地使用 2048 个互不相同的真实英文词、只是把顺序整体反转（实验文件 `evil_reversed.txt` = 官方 english.txt 逆序），映射也已被调换。固定熵 `00010203...0f` 下实测：

```
投毒短语 : zoo wave left wave question wise thank team visual panel round they
投毒实例自身 check(phrase)      = True        # 用攻击者映射自洽
官方 english 实例 check(phrase) = False       # 标准 BIP39 校验和失败
官方 english to_entropy(phrase) -> ValueError: Failed checksum.
```

原因：BIP39 的校验和位是随熵一起编进 11 位索引流的，但标准钱包用**官方词表顺序**把词还原成索引；映射被调换后，还原出的比特流与校验和必然不符（重复词情形更糟，见 5.4）。后果：

- 用户把短语输入任何主流 BIP39 钱包（或本服务日后修复后改回 `english` 加载）都会得到“无效助记词/校验和错误”；若投毒词表用的是自造词，`to_entropy` 还会直接 `LookupError`（`mnemonic.py:168-170`）。
- 用户唯一的恢复渠道是“服务一直保留并加载同一个投毒词表”这一攻击者可控状态；一旦配置变更、文件被删或服务重启换路径，新老用户的备份同时失效，资产事实锁定。这是可用性与资金安全的双重损害，也会造成大规模客诉与提现阻断。

### 5.3 影响二：塌缩映射让所有用户共享可预测的短语与种子

加载条件只数行数、不查唯一性，攻击者可以让 2048 个槽位大量重复。极端构造 `evil_collapse.txt`（2048 行全部是 `attacker-word`）实测：

```
5 次 generate(128) 的去重短语数 = 1
短语 = attacker-word × 12
该短语的种子 = 2c7053f08a3767413b2bbd8ddfe83888a5c7aeb769e496f6213f789003d
              7092e8378fdb4fac14bfaec1de8386d432c79ed4906701ceac20b544e4cc4
xprv = xprv9s21ZrQH143K49AtbAJKWtmbkwLX4rmSAFvWoAa2mrwYr8MH3uC7PD3nX8M7TatLhVKqwTt9QUsy5QbsN4vLfM9RXvX3CfWP4FmqD144uGH
```

`generate()` 的随机源仍是 `secrets.token_bytes`（128 位强随机），但 `to_mnemonic` 输出的是 `wordlist[随机索引]`；当所有索引都映射到同一个词时，**用户可见短语不含任何熵信息**，随机熵被映射层完全吞没。由于 `to_seed` 是对短语文本做 PBKDF2，而短语空间只有 1 个：

- 所有用空 passphrase（开户流程最常见的默认）创建的新用户得到**同一个 64 字节种子和同一个 BIP32 主密钥**；
- 攻击者不需要看到任何受害者的短语——他知道词表内容，就能离线算出这个唯一种子/xprv，直接监控并转走所有新账户资产；
- 即使用户设置了独立 BIP39 passphrase，种子 = PBKDF2(同一短语, `"mnemonic"+passphrase)`，攻击者仍可针对每个已知/可猜的 passphrase 派生；而服务端若把 passphrase 或派生结果集中存储，风险进一步放大。

轻度塌缩同样致命：用仅 2 个词循环填充 2048 槽位（实验中前 1024 槽 `aword`、后 1024 槽 `bword`），12 词短语空间只有 `2^12 = 4096` 种，实测枚举得到 **4096 个互不相同的种子**。攻击者可离线枚举全部短语→`to_seed`→`to_hd_master_key`，再链上扫描哪些主密钥有资产。词表中不同词的数量为 `k` 时，短语空间上界就是 `k^12`（还受重复位置与 `list.index` 语义影响），`k` 很小即可全枚举。

### 5.4 影响三：攻击者可反演任意短语、复现服务端种子

对 5.2 的唯一词置换词表，攻击者持有文件即可用同一库反演：

```
perm.to_entropy(phrase) == 000102030405060708090a0b0c0d0e0f  (与原始熵一致)
Mnemonic.to_seed(phrase) == 服务端为该短语派生的种子          (True)
```

这意味着：若攻击者本人就是用该 `language` 开户的用户（开户接口对其返回短语），或短语经日志、客服、邮件、推送等渠道泄露，他能像服务端一样算出种子与主密钥。需要强调：对**批量未知受害者**，真正的大规模威胁来自 5.3 的塌缩/枚举（不依赖看到短语）；对**定向目标**，投毒词表把“知道映射 + 拿到短语”变成确定性的密钥复现，且短语本身已不被标准钱包认可，受害者无法通过其他渠道自行恢复或发现异常。

### 5.5 影响四：库自身的校验/往返在重复词下失效

`to_entropy` 与 `check` 通过 `self.wordlist.index(word)` 把词换回索引（`:168, :219`），而 `list.index` 永远返回**第一个**匹配位置。重复词表下，生成时的真实索引与逆解得到的首现索引不一致，校验和必然对不上。实测 2 词表对固定熵生成的短语做 `to_entropy` → `ValueError: Failed checksum.`。若钱包服务在开户后用 `mnemo.check(phrase)` 或 `to_entropy` 做落库校验/恢复验证，会出现：

- 开户即校验失败、账户创建中断或被标记为异常；
- 恢复流程对合法签发的短语报“校验和错误”，形成拒绝服务与资金锁定；
- 服务端可能为绕过校验而关闭检查或改用自己的逻辑，进一步偏离 BIP39。

### 5.6 定性

BIP39 的安全模型依赖三个前提：**(a)** 随机熵来自 CSPRNG（本库满足）；**(b)** 熵到短语的映射是公开、固定、2048 个唯一词的标准词表，校验和随索引流自洽；**(c)** 种子由用户持有的短语按标准 KDF 派生。路径穿越 + 无内容校验的加载器让请求方可以替换前提 (b)：随机熵虽然仍强，但它到“用户秘密短语”的编码映射被攻击者完全控制且可信息坍缩；种子又是短语文本的确定性函数。于是攻击后果从“可能猜到密码”升级为“**所有在投毒窗口内开户的用户，其恢复短语/种子可被攻击者预先计算或枚举，且短语无法在标准钱包恢复**”。这是典型的词表投毒（wordlist poisoning）类资金安全漏洞，而根因是把不可信输入当作文件路径分量。

---

## 6. 收紧语言名，同时保住内置语种与自定义词表用法

目标：**`language` 只表示一个受信任的逻辑名，绝不再参与文件路径拼接；自定义词表保持现有可用的扩展方式。** 以下措施按“立即止血 → 结构性修复 → 纵深防御”排列，第 6.1 的选择器草图已在 `/tmp/wl-audit/verify_hardening.py` 实测：8 个攻击载荷（含全部穿越/绝对路径/NUL/大小写/带后缀/伪装 `japanese/..`）全部被拒，12 个内置语种、注册自定义别名、显式 `wordlist=` 三种合法路径全部成功生成短语。

### 6.1 服务边界：白名单 + 严格字符集（立即、零库改动）

在开户接口调用 `Mnemonic` 之前，把请求的 `language` 映射到受信任集合：

```python
import os, re
from mnemonic import Mnemonic
from mnemonic.mnemonic import ConfigurationError

BUILTIN_LANGUAGES = set(Mnemonic.list_languages())          # 实测 12 个
NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")                 # 与现有命名风格一致

# 服务端运维维护的自定义语种别名 -> 受信任词表文件绝对路径
CUSTOM_WORDLISTS = {
    # "acme_xyz": "/etc/wallet/wordlists/acme_xyz.txt",
}

def resolve_language(language: str) -> str:
    if not isinstance(language, str) or not NAME_RE.match(language):
        raise ConfigurationError("Unsupported language")
    if language in BUILTIN_LANGUAGES or language in CUSTOM_WORDLISTS:
        return language
    raise ConfigurationError("Unsupported language")
```

要点：

- 正则本身就排除了 `/`、`\`、`..`、NUL、`.`、大写等一切路径元字符；再叠加成员白名单，穿越在进入 `Mnemonic` 之前即被拒。
- 12 个自带语种的请求值与现状**逐字兼容**（`english`、`chinese_simplified`、`chinese_traditional`、`portuguese` 等下划线命名均匹配 `^[a-z][a-z0-9_]*$`）；`japanese` 命中后库内 `:73` 的全角空格分隔逻辑不变。
- 自定义语种通过**服务端配置注册表**放行，别名来自部署配置而非请求；请求方只能选别名，不能给路径。
- 不要用“黑名单过滤 `..`”之类的写法（可被编码/拼接变体绕过）；用白名单。

### 6.2 自定义词表的两条兼容通道（保住现有用法）

**通道 A（首选，库已支持，无需改库）：显式传 `wordlist=[...]`。**

`Mnemonic.__init__` 本来就有 `wordlist: list[str] | None` 参数（`mnemonic.py:56,60`）；传入列表时完全跳过路径加载，只做 2048 长度检查。服务端应由**受信任的加载代码**从受控目录读取并校验自定义词表，再把列表传入：

```python
wl = load_and_validate_wordlist("/etc/wallet/wordlists/acme.txt")  # 运维部署、权限受控
mnemo = Mnemonic("acme_xyz", wordlist=wl)
# 若自定义词表是日文风格、需要全角空格连接：
mnemo = Mnemonic("japanese", wordlist=wl)   # :73 按 language 精确选择分隔符，实测 　
```

这保留了“自定义词表 + 自定义语种标签 + 正确分隔符”的全部现有能力，且请求参数永远碰不到文件系统。实测 `Mnemonic("english", wordlist=["custom%04d" % i for i in range(2048)])` 正常生成。

**通道 B（若必须保留“按名字加载自定义文件”的部署习惯）：显式的 `wordlist_path=` + 受控根目录约束。**

建议给库增加一个独立于 `language` 的参数（或新增 `Mnemonic.from_wordlist_path(path, language=...)` 类方法），加载时做：

```python
def load_trusted_wordlist(path: str, trusted_root: str) -> list[str]:
    root = os.path.realpath(trusted_root)
    real = os.path.realpath(path)
    if os.path.commonpath([root, real]) != root:      # 禁止逃出专用词表根目录
        raise ConfigurationError("Unsupported wordlist path")
    if not os.path.isfile(real):                     # 跟随链接后仍须是常规文件
        raise ConfigurationError("Wordlist not found")
    with open(real, "r", encoding="utf-8") as f:    # 严格 UTF-8
        wl = [Mnemonic.normalize_string(w.strip()) for w in f.readlines()]
    validate_wordlist(wl)                            # 见 6.3
    return wl
```

`trusted_root` 指向专门的 `/etc/wallet/wordlists/`（或包内 `wordlist/custom/`），由运维部署、`root` 所有、服务账号只读；上传目录绝不能作为 `trusted_root`。这样即使调用方影响路径，也被 `realpath + commonpath` 关在受信根内（注意先 `realpath` 再比较，可挡符号链接逃逸）。

### 6.3 词表内容校验（无论来源都应加）

把 `:68-69` 的单一长度检查升级为完整准入：

```python
def validate_wordlist(wl: list[str]) -> None:
    if len(wl) != 2048:
        raise ConfigurationError("Wordlist must contain 2048 words.")
    wl = [Mnemonic.normalize_string(w.strip()) for w in wl]  # 与 to_entropy/to_seed 的 NFKD 对齐
    if any(not w for w in wl):
        raise ConfigurationError("Wordlist contains empty words.")
    if len(set(wl)) != 2048:
        raise ConfigurationError("Wordlist contains duplicate words.")  # 直接封死塌缩攻击
    # 可选：对 12 个内置表钉死 SHA-256（发布物校验）；自定义表要求运维签名/审批登记
```

唯一性要求与 BIP39 词表的基本性质一致（官方 12 表均为 2048 个唯一词，仓库测试向量可佐证），不会影响任何自带语种；对历史上“恰好凑 2048 行但有重复”的非标准自定义表，应视为不合规并迁移（这类表本身就会破坏 `to_entropy` 往返，见 5.5）。

### 6.4 错误归一化，消除远程预言机

开户接口在构造/生成/派生外层统一兜底，**不要把库异常的类型和文本透传给调用方**：

```python
try:
    mnemo = Mnemonic(resolve_language(req.language))   # 或带 wordlist=
    phrase = mnemo.generate(128)
    seed = Mnemonic.to_seed(phrase, req.passphrase or "")
except (ConfigurationError, ValueError, UnicodeError, OSError) as exc:
    logger.warning("wordlist load failed for language=%r: %r", req.language, exc)  # 细节只进日志
    raise ApiError(400, "unsupported language") from None
```

- 对外只保留一个通用错误（建议 400 `unsupported language`），不区分“不存在/行数错/编码错/无权限”，不回显 `str(exc)`（`PermissionError` 消息含完整路径）；
- 服务端日志记录原始语言值与异常，用于攻击检测和运维排查；
- 对同一语言值的失败做限速/告警（穿越探测通常表现为大量 `../` 与候选路径）。

### 6.5 主机与上传目录的纵深隔离

路径穿越的最终边界是**服务账号的文件系统权限**，因为加载器能打开任何它有权读的 `.txt`：

1. 钱包服务使用专用低权系统用户运行，不与上传服务同用户；
2. 文本附件目录对钱包服务账号**不可读**（附件目录属上传服务用户，权限 `0700/0600` 或独立卷/独立主机），或通过对象存储+签名 URL 交付、本地根本不落盘到该机；
3. 上传存储名随机化（UUID + 非 `.txt` 存储扩展名，如 `.dat`），原始文件名只存元数据/数据库；使“加载器强制追加 `.txt`”与“上传落盘名”无法直接对接；
4. 包目录与内置词表 `root:root 0755/0644`，服务账号只读；自定义词表目录单独受控；
5. 服务进程加沙箱（systemd `ProtectSystem=strict`、`ReadOnlyPaths=` 仅放开必要目录、`PrivateTmp=`、`NoNewPrivileges=`，或 AppArmor/SELinux 策略），并在网络层限制开户接口的调用方；
6. 上传内容进入附件目录前做类型/大小/内容扫描；附件功能与钱包词表加载属于不同信任域，不应共享目录或权限。

### 6.6 库层面的长期改进建议（可向上游/本仓库提交）

- 在 `wordlist is None` 分支对 `language` 执行严格校验：只允许 `list_languages()` 中的名字或匹配安全标识符正则，否则抛 `ConfigurationError`；
- 新增 `wordlist_path`/`from_file` 安全加载 API（含 realpath 根约束与 6.3 内容校验），把“按文件加载”从 `language` 的隐式行为中独立出来；
- 加载词条时统一 NFKD 归一化并校验唯一性（或至少在文档中明确自定义 `wordlist=` 的契约）；
- 这对合法用户向后兼容：所有文档记载的 12 个语种调用方式不变；受影响的只有“把任意路径/额外文件伪装成 language”的非公开用法——而那正是本报告描述的漏洞面。

### 6.7 现有用法兼容性对照与迁移步骤

| 现有用法 | 收紧后 | 是否受影响 |
|---|---|---|
| `Mnemonic("english")` 等 12 个内置语种 | 白名单原样放行 | 无 |
| `Mnemonic("japanese")`（全角空格分隔） | 精确名命中，`:73` 逻辑不变 | 无 |
| `Mnemonic(lang, wordlist=[...])` 自定义词表 | 继续使用显式列表参数；自定义日文表配 `language="japanese"` | 无（推荐路径） |
| 服务端把运维投放的自定义 `.txt` 按名字经 `language` 加载 | 迁入 6.1 注册表（别名→路径）或 6.2 通道 B `wordlist_path=` | 需小改服务端，请求契约可保持语言别名不变 |
| 依赖 `language` 含 `../`/绝对路径加载任意文件 | 新校验一律拒绝 | 属于被修复的滥用，非支持用法 |
| 上传目录中的文本附件被钱包流程读取 | 权限隔离 + 随机存储名后不可达 | 攻击链被切断 |

建议落地顺序：

1. **当天**：服务端加 6.1 白名单（先以“记录但不拦截”模式跑几天，盘点线上实际出现过的 `language` 值和自定义词表），同时加 6.4 错误归一与告警；
2. **一周内**：把自定义词表迁移到 `wordlist=` 或注册表/`wordlist_path=`，上线 6.3 内容校验（先对新加载的表启用唯一性/归一化，观察是否有历史自定义表不合规）；
3. **同期**：完成 6.5 上传目录权限与命名整改、服务账号降权与沙箱；
4. **后续**：把 6.6 的库级加固与测试（穿越载荷、预言机异常类型、重复词拒绝）补进 `tests/`，并在 `README.rst` 明确“`language` 只接受内置语种或受信别名；自定义词表请用 `wordlist=`”。

---

## 7. 验证记录（可复现）

实验脚本与数据在会话外的 `/tmp/wl-audit/`（未写入项目仓库；脚本自行把仓库 `src` 插入 `sys.path`，以 `python3 -I` 运行，避免环境污染）：

- `probe_oracle.py`：13 个语言名载荷的加载矩阵，输出第 2、4 节的异常分类；
- `demo_impact.py`：塌缩/置换/二词词表的短语、种子、xprv、校验和反演演示；
- `verify_hardening.py`：6.1/6.2 建议选择器对攻击载荷与合法用法的验证；
- `uploads/`：模拟同机文本附件目录，含 `evil_collapse.txt`（2048 行全同词）、`evil_reversed.txt`（官方英文表逆序）、`short.txt`（7 行）、`badutf8.txt`（非法 UTF-8）、`noread.txt`（mode 000）、`adir.txt/`（名为 `.txt` 的目录）、`trailing_blank.txt`（2048 词+尾空行=2049 条）、`link.txt`（符号链接）、`no_final_nl.txt`、`crlf.txt`。

关键实测结果：

```
python3 -m unittest / tests/test_mnemonic.py (PYTHONPATH=src): Ran 7 tests ... OK
穿越加载 evil_collapse / evil_reversed / link / no_final_nl / crlf : ACCEPTED len=2048
short / trailing_blank / adir / 不存在路径 / 前导斜杠路径        : ConfigurationError("Language not detected" | "Wordlist must contain 2048 words.")
badutf8                                                          : UnicodeDecodeError
noread (mode 000, 非 root 用户)                                  : PermissionError
塌缩词表 5 次生成去重短语数 = 1；其二词枚举空间 = 4096 个种子
逆序词表短语在官方 english 下 check=False、to_entropy=Failed checksum；
攻击者用投毒表 to_entropy 还原熵一致、to_seed 与服务端派生一致
加固选择器：8/8 攻击载荷 blocked；english/japanese/chinese_simplified/czech/
portuguese/注册别名 acme_custom 全部 OK；显式 wordlist= 自定义列表 OK
```

复现命令：

```bash
# 仓库基线测试
cd /srv/fb2/mei8085/0918-python-mnemonic-5-0e24ff44
PYTHONPATH=src python3 tests/test_mnemonic.py
# 评估实验（脚本与夹具位于 /tmp/wl-audit）
python3 -I /tmp/wl-audit/probe_oracle.py
python3 -I /tmp/wl-audit/demo_impact.py
python3 -I /tmp/wl-audit/verify_hardening.py
```

---

## 8. 关键代码位置索引

| 内容 | 位置 |
|---|---|
| 语言名拼路径、exists/isfile、读取与 strip | `src/mnemonic/mnemonic.py:60-66` |
| 仅有的 2048 行计数校验 | `src/mnemonic/mnemonic.py:68-69` |
| 日文分隔符的精确字符串判断 | `src/mnemonic/mnemonic.py:73` |
| 内置语种列举（白名单数据源） | `src/mnemonic/mnemonic.py:75-81` |
| NFKD 归一化（仅用于输入/种子） | `src/mnemonic/mnemonic.py:83-92` |
| 随机熵生成 | `src/mnemonic/mnemonic.py:150` |
| 索引→词映射与短语拼接 | `src/mnemonic/mnemonic.py:196-210` |
| 短语→熵（`wordlist.index` + 校验和） | `src/mnemonic/mnemonic.py:153-194`（查询在 `:168`，校验在 `:191-193`） |
| `check` 校验 | `src/mnemonic/mnemonic.py:212-229` |
| 短语→BIP39 种子 PBKDF2 | `src/mnemonic/mnemonic.py:246-256` |
| 种子→BIP32 xprv | `src/mnemonic/mnemonic.py:258-282` |
| 12 个内置词表文件 | `src/mnemonic/wordlist/{english,japanese,korean,french,italian,spanish,turkish,czech,portuguese,chinese_simplified,chinese_traditional,russian}.txt` |
