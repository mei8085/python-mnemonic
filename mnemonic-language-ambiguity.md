# Mnemonic 恢复中的语言歧义：词表判别与整句合法性验证的交接

> 分析对象：`src/mnemonic/mnemonic.py`（python-mnemonic 0.21 快照，提交 `b57a5ad`
> “fix: normalize the words in the wordlist according to NFKD.”，分支 `task/875`）
> 证据数据：随仓公开向量 `vectors.json`（12 种语言 × 24 条）、`tests/test_mnemonic.py`、
> `src/mnemonic/wordlist/*.txt`（12 个词表，各 2048 词）
> 验证环境：Python 3.12，`PYTHONPATH=src python3 -m unittest discover -s tests`
> （7 个测试全部通过）；文中所有计数与例句均为对该快照的实测结果，复现方法见附录 A。

## 0. 结论速览

1. **`Mnemonic.detect_language()` 是词表层的候选筛选器，不是合法性裁决器。**
   它只依据“输入 token 是否为某语言词表中某个完整词，或某个词的前缀”来收敛语言集合
   （`src/mnemonic/mnemonic.py:94-128`）。它**从不计算 BIP39 校验和**，并且明确允许
   “只匹配前缀”的证据决定结果。

2. **整句合法性由密码学闸门裁决**：`Mnemonic.check()`（`mnemonic.py:212-229`）与
   `Mnemonic.to_entropy()`（`mnemonic.py:153-194`）要求每个 token 都是词表中的
   **完整词**，并校验末尾 4–8 bit 的 SHA-256 校验和。词表判别与整句验证之间必须有
   一个显式的**交接（handoff）**：判别产出候选，验证做全候选扇出与仲裁。

3. **必须让使用者选择语言的情形**（详见第 7 节）：判别器抛出 `Language ambiguous` /
   `Language unrecognized`；全候选 `check()` 扇出后有 **≥2 个语言同时通过校验**；
   自动判别的语言与校验门唯一认可的语言不一致；输入是前缀/缩写且展开结果随语言分叉；
   以及任何校验失败后需要人工纠错的场合。

4. **边界（关键安全事实）**：BIP39 种子由 `Mnemonic.to_seed()`（`mnemonic.py:246-256`）
   对 **NFKD 规范化后的原句字符串**做 PBKDF2 得到，**不读取词表、与语言标签无关**。
   因此，只要恢复界面最终用于派生种子的是用户输入并确认的**同一句完整文本**，
   猜错语言不会改变种子；“把资金恢复到错误路径”只可能发生在界面通过**错误语言的
   词表对输入做展开、纠错、熵解码或再编码**，从而改变了进入种子派生的句子/熵时
   （第 5 节）。恢复界面的职责就是用第 4 节的交接协议把这条链路封死。

---

## 1. 问题：三类相互叠加的词表证据

恢复界面收到的助记词文本，在 12 个内置词表之间会同时出现以下三种证据形态，
本仓库的测试用例 `test_detection`（`tests/test_mnemonic.py:57-93`）把它们全部固化为
回归断言：

### 1.1 跨语言共享完整单词

同一个拼写可以是多个词表中的**完整词**，但在各词表中的**索引几乎总是不同**。
对本快照 12 个词表做集合交统计：

- 共有 **1436 个拼写**被 ≥2 个语言词表同时收录（规范化后比较）。
- 两两交集规模（仅列非零）：

| 词表对 | 共享完整词数 |
|---|---:|
| chinese_simplified ~ chinese_traditional | 1275 |
| english ~ french | 100 |
| english ~ turkish | 22 |
| turkish ~ czech | 15 |
| turkish ~ spanish | 13 |
| french ~ turkish | 9 |
| turkish ~ portuguese | 4 |
| turkish ~ italian | 4 |

典型例子（同一拼写、不同 11-bit 索引）：

| 共享词 | english 索引 | french 索引 |
|---|---:|---:|
| `science` | 1543 | 1727 |
| `brave` | 218 | 277 |
| `vital` | 1960 | 2020 |
| `fragile` | 739 | 861 |
| `source` | 1664 | 1801 |
| `wagon` | 1970 | 2041 |

测试中的最小样本是 `jaguar`：它同时是 english 与 french 的完整词
（`tests/test_mnemonic.py:76-78` 断言 `detect_language("jaguar jaguar")` 抛歧义）；
`abandon` 同样同时是英/法完整词，而 `about` 只在 english 是完整词、
`aboutir` 只在 french 是完整词——于是 `"abandon about"` 判 english、
`"abandon aboutir"` 判 french（`tests/test_mnemonic.py:84-85`）。

### 1.2 只匹配前缀（缩写输入）

恢复界面的输入框常带自动补全，用户可能只输入词的前几个字母。`detect_language`
的 docstring 明确把这种情况纳入判别（`mnemonic.py:96-105`）：

> “Scan the Mnemonic until the language becomes unambiguous, **including as
> abbreviation prefixes**.”

算法用 `any(c.startswith(word) for c in p.wordlist)`（`mnemonic.py:112`）做前缀漏斗。
测试中的经典前缀链：

- `"fru wago dw"` → `fruit / wagon / dwarf` 的前缀，逐层过滤后只剩 english
  （`tests/test_mnemonic.py:63-65`）；
- `"fru wago dur enje"` → 加入 `enje`（`enjeu` 的前缀）后只剩 french
  （`tests/test_mnemonic.py:66-68`）；
- `"flane"` 同时是 czech 词 `flanel` 与 portuguese 词 `flanela` 的唯一前缀，
  单独一个 token 无法区分，必须靠精确票或显式选择
  （`tests/test_mnemonic.py:90-93`）。

注意：前缀证据比完整词弱得多——`Mnemonic.expand_word()` 自己也声明
“this is not a validation routine”（`mnemonic.py:239-241`）。

### 1.3 相互矛盾的词表证据

当不同 token 指向不同语言，或同一 token 在多个语言中都是完整词时，词表证据内部
矛盾，判别器只能抛错：

- `"jaguar jaguar"`：`jaguar` 在 english/french 都是完整词，第二阶段的“唯一精确票”
  对每个语言集合都得到大小 2 的集合，无票可投 →
  `ConfigurationError: Language ambiguous between english, french`。
- `"favor finan"`：前缀漏斗把候选缩到 `{czech, english, french, portuguese,
  spanish, turkish}` 再到 `{czech, french}`，但两个 token 在这两个幸存词表中
  **都不是完整词**，精确票为空 → 抛歧义
  （`tests/test_mnemonic.py:88-89`）。
- `"jaguar xxxxxxx"`：`xxxxxxx` 在所有 12 个词表中连前缀都不是 →
  `ConfigurationError: Language unrecognized for 'xxxxxxx'`
  （`tests/test_mnemonic.py:70-73`）。

在本快照词表下还有一个值得记录的实测事实：`"fav finance"` 之所以判 czech
（`tests/test_mnemonic.py:87`），是因为本快照的 `english.txt` 中**没有**
`finance`、`favor` 等常见标准 BIP39 词（成员检查与 `grep` 均可验证；
词表仍为 2048 个唯一词、按字母序排列），`finance` 一步就把 english 淘汰，
随后 czech 词表中的完整词 `finance` 投出唯一精确票。这说明**判别结论完全绑定于
随仓词表的实际拼写与排序**；换词表版本后个别用例的返回可能改变，但下文的交接
协议与决策规则不变。

---

## 2. 实现地图：四个职责分离的环节

| 环节 | 位置 | 职责与关键性质 |
|---|---|---|
| 词表装载 | `Mnemonic.__init__` `mnemonic.py:56-73` | 按 `language` 读 `wordlist/<lang>.txt`；强制 2048 词（`:68-69`）；日语分隔符为表意空格 `U+3000`，其余为 ASCII 空格（`:73`）；默认语言 `"english"`（`:56`） |
| 语言枚举 | `list_languages` `mnemonic.py:75-81` | 列出词表目录下全部 `.txt` 主干名；顺序来自 `os.listdir`，**不保证稳定** |
| Unicode 规范化 | `normalize_string` `mnemonic.py:83-92` | 对 `str`/`bytes` 做 **NFKD**（`:92`）；本快照词表文件本身已按 NFKD 存储（提交 `b57a5ad` 主题；实测 12 个文件全部满足 `NFKD(w)==w`，法语词以分解重音存储，捷克语文件在本快照为纯 ASCII 形态） |
| 语言判别 | `detect_language` `mnemonic.py:94-128` | 类方法；两阶段算法；返回语言名字符串或抛 `ConfigurationError` |
| 熵→助记句 | `to_mnemonic` `mnemonic.py:196-210` | 熵 + SHA-256 校验位 → 11-bit 索引 → 词表词，按语言分隔符拼接 |
| 句→熵（严格） | `to_entropy` `mnemonic.py:153-194` | 校验词数、逐词**精确**查索引、重建熵、校验和不符抛 `ValueError("Failed checksum.")`（`:193`） |
| 整句校验（布尔） | `check` `mnemonic.py:212-229` | NFKD 整句 → 按 ASCII 空格切分 → 长度门 → 查索引（未知词被 `except ValueError` 吞掉返回 `False`，`:217-223`）→ 比对校验和 |
| 前缀补全 | `expand_word` / `expand` `mnemonic.py:231-244` | 精确词原样返回；唯一前缀匹配返回该词；多匹配或无匹配返回输入本身；**不是验证** |
| 种子派生 | `to_seed` `mnemonic.py:246-256` | 类方法；NFKD 规范化助记句与口令，盐为 `"mnemonic"+passphrase`，PBKDF2-HMAC-SHA512 × 2048，输出 64 字节；**不接收语言、不碰词表** |
| BIP32 主密钥 | `to_hd_master_key` `mnemonic.py:258-282` | 由 64 字节种子做 HMAC-SHA512（密钥 `"Bitcoin seed"`）并序列化 xprv |
| CLI / 默认路径 | `main` `mnemonic.py:285-294` | 命令行硬编码 `Mnemonic("english")`（`:293`）——宿主程序若照此默认值兜底，是非英语恢复的风险点 |

> 注意：`ConfigurationError` 定义在 `mnemonic.mnemonic` 模块，包入口
> `src/mnemonic/__init__.py` 只导出了 `Mnemonic`，恢复界面若要精确捕获判别异常，
> 需 `from mnemonic.mnemonic import ConfigurationError`。

### 2.1 `detect_language` 的精确算法

```
code = NFKD(code)
possible = { Mnemonic(lang) for lang in list_languages() }   # 12 个词表实例
words    = set(code.split())                                 # 按 Unicode 空白切分、去重
# 阶段一：前缀漏斗（mnemonic.py:109-115）
for word in words:
    possible = { p for p in possible
                 if any(c.startswith(word) for c in p.wordlist) }
    if not possible:
        raise ConfigurationError(f"Language unrecognized for {word!r}")
if len(possible) == 1:
    return possible.pop().language
# 阶段二：唯一精确票（mnemonic.py:119-125）
complete = set()
for word in words:
    exact = { p for p in possible if word in p.wordlist }
    if len(exact) == 1:
        complete.update(exact)
if len(complete) == 1:
    return complete.pop().language
raise ConfigurationError(
    f"Language ambiguous between {', '.join(p.language for p in possible)}")
```

实测追踪（候选集合的变化与 `tests/test_mnemonic.py:57-93` 的断言一一对应）：

| 输入 | 阶段一关键收敛 | 阶段二精确票 | 返回 / 异常 |
|---|---|---|---|
| `security` | 该词直接把 12 语言缩到 english | — | `english` |
| `fruit wave dwarf` | `dwarf` 一步缩到 english | — | `english` |
| `fru wago dw` | `dw` 缩到 english（`dwarf` 等） | — | `english` |
| `fru wago dur enje` | `enje` 缩到 french（`enjeu`） | — | `french` |
| `abandon about` | `abandon`→{en,fr}；`about` 保持 {en,fr} | `about` 仅 english 精确 | `english` |
| `abandon aboutir` | `aboutir` 缩到仅 french | — | `french` |
| `jaguar security` | `security` 缩到仅 english | — | `english` |
| `jaguar aboyer` | `aboyer` 缩到仅 french | — | `french` |
| `jaguar jaguar` | 停留 {english, french} | `jaguar` 在两者皆精确，`exact` 大小 2，无票 | **raise ambiguous** |
| `fav finance` | `finance`→{czech, french}；`fav` 保持该集合 | `finance` 仅 czech 精确 | `czech` |
| `fav financer` | `financer` 缩到仅 french | — | `french` |
| `favor finan` | 经多 token 收敛到 {czech, french} | 两 token 均非幸存表的完整词 | **raise ambiguous (czech, french)** |
| `flanel` | →{czech, portuguese} | `flanel` 仅 czech 精确 | `czech` |
| `flanela` | →仅 portuguese | — | `portuguese` |
| `flane` | →{czech, portuguese} | 均非精确词 | **raise ambiguous (czech, portuguese)** |
| `jaguar xxxxxxx` | `xxxxxxx` 在所有表均无前缀 | — | **raise unrecognized for 'xxxxxxx'** |

两个实现细节会影响宿主侧设计：

- **异常消息里的候选顺序不稳定**：候选来自 `set` 与 `os.listdir`，`Mnemonic`
  实例的集合迭代顺序受对象分配/哈希影响。同一 `"jaguar jaguar"` 在不同调用中
  观测到 `between french, english` 与 `between english, french` 两种顺序。
  UI 不应解析异常字符串取候选，应自行做结构化扇出（第 4 节）。
- **判别可能仅凭前缀唯一性返回语言**：阶段一只要剩一个语言就返回，即使所有 token
  都不是该表的完整词（例如一个只在单一语言中出现的唯一前缀）。因此
  `detect_language` 的返回值在语义上只是“词表证据最一致的语言”，不是
  “该句是此语言下合法 BIP39 助记词”的证明。

---

## 3. 整句合法性验证：交接的另一端

### 3.1 BIP39 的位结构与校验和宽度

每个词编码 11 bit，`N` 个词共 `11N` bit；校验和长度由
`checksumLengthBits = concatLenBits // 33` 计算（`mnemonic.py:175`；
`check` 中对应 `l // 33`，`mnemonic.py:226`）：

| 词数 N | 总位长 11N | 熵 ENT | 校验和 CS | 错误语言下碰撞概率（所有词都能精确查到时） |
|---:|---:|---:|---:|---:|
| 12 | 132 | 128 | 4 | 2⁻⁴ = 1/16 |
| 15 | 165 | 160 | 5 | 2⁻⁵ = 1/32 |
| 18 | 198 | 192 | 6 | 2⁻⁶ = 1/64 |
| 21 | 231 | 224 | 7 | 2⁻⁷ = 1/128 |
| 24 | 264 | 256 | 8 | 2⁻⁸ = 1/256 |

校验位是熵的 SHA-256 的前 CS 位（`mnemonic.py:184-193` 与 `:228`）。
这意味着校验门对“随机/错误解释”有强拒绝力，但它只有 4–8 bit，
**不能在两个都能容纳全部词的词表之间提供绝对的语言仲裁**——12 词助记词在错误
语言下若所有词恰好都是该表完整词，校验和通过的概率高达 1/16（第 6.2 节有实测）。

### 3.2 `check` 与 `to_entropy` 的分工与坑

| 维度 | `check(sentence)` | `to_entropy(words)` |
|---|---|---|
| 返回 | `bool`，内容错误不抛异常 | `bytearray` 熵；错误抛 `ValueError`/`LookupError` |
| 未知词 | 捕获 `wordlist.index` 的 `ValueError` → `False`（`:217-223`） | 直接由 `list.index` 抛 `ValueError`（`:168`）；`if ndx < 0`（`:169-170`）实际不可达 |
| 规范化 | 先对**整句** NFKD，再 `split(" ")`（`:213`） | 字符串入参时先 `split(" ")`（`:154-155`），仅对**每个词**单独 NFKD（`:168`） |
| 词数门 | 不在 `[12,15,18,21,24]` → `False`（`:215-216`） | 同集合，不符抛 `ValueError`（`:156-160`） |
| 用途 | UI 提交前的合法性闸门 | 需要恢复熵/做熵级处理时 |

由此产生两个必须在交接层处理的边界（均已实测）：

1. **日语分隔符 `U+3000`**：NFKD 会把表意空格兼容分解为 ASCII 空格
   （实测 `NFKD("　") == " "`），所以 `check()` 对 `vectors.json` 中的日语
   向量句（以 `U+3000` 连接，如 `そつう　れきだい　…`）返回 `True`，
   `detect_language` 用 `str.split()`（按任意 Unicode 空白切分）也能正确判别；
   但把**原始 `U+3000` 字符串直接传给 `to_entropy`** 会在 `split(" ")` 后得到
   1 个 token，触发 “Number of words must be … but it is not (1).”。
   传入 list，或先做 ` " ".join(NFKD(s).split())` 再调用，即可正常得到 16 字节熵。
2. **多余空白**：`check` 按字面 `split(" ")`，双空格会产生空 token 而返回 `False`；
   `detect_language` 的 `split()` 不受影响。交接层应先做空白归一
   （`" ".join(Mnemonic.normalize_string(text).split())`），实测双空格英文向量经此
   归一后 `check` 恢复 `True`。

### 3.3 “每个词都在词表里”远不等于“整句合法”

仓库自带的失败校验向量就是反例：
`"bless cloud wheel regular tiny venue bird web grief security dignity zoo"`
是 12 个标准英文词，但 `Mnemonic("english").check(...)` 为 `False`
（`tests/test_mnemonic.py:50-55`）。因此交接中**任何单环节通过都不能替代
整句校验和**：判别通过 ≠ 查词通过 ≠ 校验和通过。

---

## 4. 交接契约：词表判别 → 全候选整句验证 → 决策

库本身只提供零件，没有“恢复编排器”。恢复界面应实现如下四步交接。

### 步骤 0：规范化与 token 化（只做一次）

```python
from mnemonic import Mnemonic

def canonicalize(text: str) -> str:
    # BIP39 要求 NFKD；str.split() 同时吃掉 ASCII 空格、制表符与日语 U+3000，
    # 再用 ASCII 空格重组，保证后续 check()/to_entropy() 的 split(" ") 行为一致。
    return " ".join(Mnemonic.normalize_string(text).split())
```

规范化后的句子同时用于：判别、全候选校验、以及最终 `Mnemonic.to_seed()`
（`to_seed` 内部还会再做一次 NFKD，幂等）。**用户原始输入应保留用于展示与
逐词核对。**

### 步骤 1：语言来源分级

- **用户显式选择 / 账户已知语言**：以该语言为准，直接构造 `Mnemonic(lang)`；
  自动判别结果只用于预填和旁证，不得覆盖用户选择。
- **未指定**：调用 `Mnemonic.detect_language(sentence)` 做词表初筛，
  捕获 `ConfigurationError`。但不要依赖异常消息中的候选顺序。

### 步骤 2：全候选整句扇出（交接的核心动作）

对 `Mnemonic.list_languages()` 的**全部 12 个语言**（而不是只信判别器的幸存集合；
对完整词输入，真语言必然通过阶段一，但前缀/混合输入下全量扇出更稳）分别计算：

- `covered`：每个 token 都能在该词表中**精确**查到索引；
- `valid`：`covered` 且 `Mnemonic(lang).check(sentence)` 为真；
- 必要时对 `valid` 语言调用 `to_entropy()` 取得熵并记录，供熵级流程使用。

参考实现（其决策行为已用本文全部代表性样本实测）：

```python
from mnemonic import Mnemonic
from mnemonic.mnemonic import ConfigurationError

LANGUAGES = Mnemonic.list_languages()
MNEMONICS = {lang: Mnemonic(lang) for lang in LANGUAGES}  # 复用实例，避免每次判载重读 12 个文件

def evaluate_recovery(text: str) -> dict:
    sentence = " ".join(Mnemonic.normalize_string(text).split())
    try:
        detected = Mnemonic.detect_language(sentence)
        detect_error = None
    except ConfigurationError as exc:
        detected, detect_error = None, str(exc)

    covered, valid = [], []
    tokens = sentence.split(" ")
    for lang, m in MNEMONICS.items():
        try:
            [m.wordlist.index(w) for w in tokens]
        except ValueError:
            continue  # 存在不是该语言完整词的 token
        covered.append(lang)
        if m.check(sentence):
            valid.append(lang)

    return {
        "sentence": sentence,
        "detected": detected,
        "detect_error": detect_error,
        "covered": covered,
        "valid": valid,
    }

def recovery_decision(text: str):
    r = evaluate_recovery(text)
    if len(r["valid"]) == 1:
        return "auto_preselect", r["valid"]   # 可自动预选，但确认页必须展示语言并允许改选
    if len(r["valid"]) >= 2:
        return "ask_user", r["valid"]          # 校验门也无法仲裁 -> 必须让用户选
    if r["detected"]:
        return "needs_correction", [r["detected"]]
    return "ask_user", r["covered"] or LANGUAGES  # 无任何合法解释 -> 人工核对/手选语言
```

### 步骤 3：按决策表执行

| 情形 | 判别器表现 | 全候选 `check` 扇出 | 含义 | 界面动作 |
|---|---|---|---|---|
| **A 一致** | 返回 `L` | 仅 `L` valid（通常也仅 `L` covered） | 词表证据与密码学校验一致 | 预选 `L`，显示“识别语言：L”+ 语言切换器；用户确认后派生种子 |
| **B 判别歧义、校验唯一** | `raise ambiguous` | 恰好 1 个语言 valid | 词表无法分，但校验和仲裁出唯一 BIP39 解释 | 可自动采用该语言，但**必须在恢复确认页明示语言并允许改选**（纵深防御，见 C 的碰撞） |
| **C 多重合法** | 常为 `raise ambiguous` | **≥2 个语言 valid** | 校验和位数有限或近亲词表同序；密码学证据也无法仲裁 | **必须让使用者选择语言**，列出候选及词表；选定前不得进入资金路径 |
| **D 零合法** | 可能返回 `L`（前缀式证据）或抛错 | `valid == []` | 拼写错误、前缀未确认、空白/分隔符问题、校验和损坏 | 不派生资金；在用户确认的语言内做前缀建议（仅建议），用户采纳为完整词后重新走步骤 2 |
| **E 全表无词** | `raise unrecognized for '<w>'` | `covered == []` | token 不属于任何内置词表（错字、错误脚本、混入字符、规范化不匹配） | 逐词核对 + 手动语言选择/词表输入；**禁止静默回退 english** |
| **F 用户指定** | 不调用或仅作旁证 | 所选语言 `check` 为真 | 最高优先级 | 直接继续；若校验失败转入 D |

交接的本质是**证据权的分层移交**：`detect_language` 把“词表像哪种语言”的
候选集合交给验证门；`check/to_entropy` 用 BIP39 校验和把候选收敛为
“哪些语言下这是一条合法助记句”；当验证门自身不能唯一收敛（情形 C）时，
决策权必须上交使用者——这是信息论边界，不是实现缺陷。

---

## 5. 自动猜语言如何把资金送上错误路径

该库是参考实现而非恢复应用，库内不存在“检测后自动恢复”的编排。风险全部来自
宿主界面如何串接这些零件。结合实现，可归纳出四条真实因果链：

**M1｜前缀展开用猜错的词表改写输入。**
`expand_word`（`mnemonic.py:231-241`）返回“猜测语言词表中的唯一前缀补全”。
同一个前缀 `flane`：

- 在 czech 词表中唯一匹配 `flanel` → `expand_word("flane") == "flanel"`；
- 在 portuguese 词表中唯一匹配 `flanela` → 同输入得到 `flanela`；
- 在 english/french 中无匹配 → 原样返回 `flane`。

若界面在自动判别的语言上对输入做展开，并直接用展开后的句子派生种子
（或把补全当作已确认输入），则进入 `to_seed` 的句子因语言选择不同而不同，
得到完全不同的 PBKDF2 种子与地址。第 6.3 节同时给出“前缀缩写→正确展开→
校验通过”的快乐路径，说明展开本身可用，但它必须在**语言已确认 + 展开结果经
整句校验**的前提下才安全。

**M2｜捕获歧义后静默回退英文默认值。**
构造函数默认 `language="english"`（`mnemonic.py:56`），CLI 硬编码 english
（`mnemonic.py:293`），README 示例也以 english 为主。若恢复界面写成
“try detect；except → `Mnemonic("english")`”，面对法语/捷克语/中文等句子，
英文路径通常在查词或校验和处安全失败（`check` 返回 False 或 `to_entropy`
抛错）；但如果界面接着用英文词表做模糊纠错/自动补全并替换原词，就会把用户
原句改写成英文句子再派生种子——这正是“资金恢复到错误路径”的典型形态。
正确做法是转入决策表的 C/E，而不是默认英文。

**M3｜熵解码/再编码路径遭遇跨语言校验和碰撞。**
共享词在不同词表中索引不同（第 1.1 节）。若界面用猜错的语言调用
`to_entropy`，而所有词恰好都存在于该词表且 4–8 bit 校验和偶然通过，
`to_entropy` 会成功返回一个**不同的熵**；随后若用该语言 `to_mnemonic`
再编码、或直接以熵派生密钥，就会走到另一条资金路径。第 6.2 节的 60 个构造样本
中实测出现 2 例英/法双通过，其中
`science brave vital fragile stable immense public jaguar machine village festival festival`
在 english 下解出熵 `c0e36bd42e3d3ce32b43b9859e8154aa`，在 french 下解出
`d7e457f235de22fdb0fc2e935f619632`——同一句文本、两个合法但不同的熵。

**M4｜把判别结果当作合法性结论，跳过校验门。**
`detect_language` 不做校验和，且可能仅凭唯一前缀返回语言。界面若
`lang = detect(text); mnemo = Mnemonic(lang); seed = to_seed(text)`
而不调用 `check`，则任何词表层面的误判都不会被拦截。注意 `to_seed`
本身**不验证**助记词（`mnemonic.py:246-256` 只做 KDF），所以跳过校验时
错误会直接传导到种子层。

### 实现给出的硬边界（什么情况下语言猜错也不会错钱）

- `Mnemonic.to_seed()` 是 **NFKD 规范化句串 + 口令的纯函数**
  （`mnemonic.py:248-255`），既不接收 `language` 也不读取任何词表。
  因此，只要钱包/恢复界面最终对**用户输入并确认的同一句完整文本**调用
  `to_seed`（BIP39 钱包的标准做法），语言标签错误、甚至 `check` 失败，
  都不会改变种子——BIP39 种子在规范层面就与词表语言无关，语言只是助记词的
  书写/编码层。
- 真正的分叉点只有两类词表介导操作：(a) **在种子派生之前改写句子**
  （前缀展开、自动纠错、规范化之外的替换）；(b) **以词表索引解码熵并用于
  再编码或非 BIP39 的熵级派生**。第 4 节交接协议与第 7 节强制选择规则
  正是为了保证这两类操作只在语言经证据确认后发生。
- NFKD 保证同一语言的 NFC/NFD/NFKC/NFKD 书写收敛到同一种子
  （`tests/test_mnemonic.py:95-120` 用捷克语句子与口令四态等值验证）；
  但 NFKD 只是规范化，**不做文字转写/翻译**：西里尔、CJK、假名不会变成
  拉丁字母，也不会删去词表中的附加符号。

---

## 6. 实证边界：用本快照实现与 `vectors.json` 说话

`vectors.json` 随仓提供 12 个语言各 24 条向量，每条为
`[熵十六进制, 助记句, passphrase="TREZOR" 下的 BIP39 seed, BIP32 xprv]`；
`tests/test_mnemonic.py::test_vectors`（`:44-48`）对每条做
`to_mnemonic` 重现、`check`、seed、xprv 四重核对，本环境全部通过。
其中 english 前 4 条即经典 BIP39 公开向量，例如熵
`00000000000000000000000000000000` 对应
`abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about`，
TREZOR 口令种子
`c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04`。

### 6.1 全部 288 条公开向量的判别 × 跨语言校验矩阵

对每条向量同时运行 `detect_language` 与 12 语言 `check()` 扇出：

| 向量语言 | 判别返回自身 | 判别抛歧义 | `check` 仅自身通过 | `check` 双语言通过 |
|---|---:|---:|---:|---:|
| english | 24 | 0 | 24 | 0 |
| french | 24 | 0 | 24 | 0 |
| italian | 24 | 0 | 24 | 0 |
| japanese | 24 | 0 | 24 | 0 |
| korean | 24 | 0 | 24 | 0 |
| russian | 24 | 0 | 24 | 0 |
| spanish | 24 | 0 | 24 | 0 |
| turkish | 24 | 0 | 24 | 0 |
| portuguese | 24 | 0 | 24 | 0 |
| czech | 24 | 0 | 24 | 0 |
| chinese_simplified | 20 | 4 | 20 | 4（与 traditional） |
| chinese_traditional | 20 | 4 | 20 | 4（与 simplified） |

**280/288 条向量**：判别唯一指向自身语言，且只有自身语言通过校验——
词表判别与密码学闸门在公开向量上完全一致。

**8 条例外恰好是中文全重复边角向量**（`vectors.json` 中
`chinese_simplified` 与 `chinese_traditional` 的第 `0、7、8、11` 条）：

| 条目 | 词数 | 熵形态 | 句子骨架 | 双语言校验 | 两表熵/种子 |
|---|---:|---|---|---|---|
| `#0` | 12 | 全 `00`（16B） | 11×`的`(索引0) + `在`(索引3) | 简✓ 繁✓ | 熵相同、seed 相同 |
| `#7` | 18 | 全 `ff`（24B） | 17×`歇`(索引2047) + `裕`(索引2001) | 简✓ 繁✓ | 熵相同、seed 相同 |
| `#8` | 24 | 全 `00`（32B） | 23×`的` + `性`(索引102) | 简✓ 繁✓ | 熵相同、seed 相同 |
| `#11` | 24 | 全 `ff`（32B） | 23×`歇` + `佳`(索引1967) | 简✓ 繁✓ | 熵相同、seed 相同 |

机理：全 0/全 `ff` 熵把绝大多数 11-bit 索引推到词表头部 `0` 或尾部 `2047`，
而简繁两个中文词表在这些位置以及相关校验字（`在`=3、`性`=102、
`裕`=2001、`佳`=1967）上**使用相同字符与相同索引**，于是同一串词在两个词表
下重建出同一位串与同一校验和。`detect_language` 对这 8 条全部正确地抛出
`Language ambiguous between chinese_simplified, chinese_traditional`，
扇出校验也给出双 valid——**这是公开向量本身就携带的、任何词表或校验机制都
无法拆分的语言歧义**，界面必须让用户选择简体/繁体。对这 8 条而言，由于输入
句串完全相同，`to_seed` 的种子在两种标签下本来就相同（向量中两语言条目 seed
逐字一致），所以它不构成种子层面的资金分叉；但它证明“多语言同时合法”是真实
存在的边界，且对熵解码/词表介导流程仍需用户确认语言。

### 6.2 构造对抗样本：判别必歧义、校验可仲裁 / 不可仲裁

为压测交接边界，用确定性随机种子（`random.seed(20261206)`）构造只由
english∩french 的 100 个共享完整词组成的**合法英文 12 词助记句**：
任选前 11 个共享词确定前 121 bit，再在共享词池中寻找第 12 个词，使其索引
低 4 bit 恰好等于 `SHA256(重建熵)` 的高 4 bit（即满足 12 词校验和），
并用 `Mnemonic("english").check` 验证。

批量 60 句的结果：

- `detect_language` **60/60 全部抛出 en/fr 歧义**——因为每个 token 在两个词表
  中都是完整词，阶段二的 `exact` 集合大小恒为 2，永远产生不了唯一票；
- 全候选 `check`：english **60/60 通过**（构造保证）；french **2/60 通过**，
  与 12 词 4-bit 校验和的理论碰撞率 1/16 同量级（小样本波动）。

两个可直接复现的代表句：

- **路径 B（校验门唯一仲裁）**：
  `angle notable source image bonus opinion panda spatial impact social source abandon`
  （english 熵 `08d2d34038a19736e7de8471d9bf4000`）。
  `detect_language` 抛 `Language ambiguous between french, english`；
  扇出 `valid == ['english']`；`Mnemonic('french').to_entropy(...)` 抛
  `ValueError: Failed checksum.`。交接协议应自动预选 english 但要求确认。
- **路径 C（校验门也不能仲裁，必须问用户）**：
  `science brave vital fragile stable immense public jaguar machine village festival festival`
  （english 熵 `c0e36bd42e3d3ce32b43b9859e8154aa`；french 熵
  `d7e457f235de22fdb0fc2e935f619632`）。`check` 在 en/fr 下均为真，
  但同一句串的 `Mnemonic.to_seed(code)` 唯一。这一句同时演示了第 5 节 M3 的
  熵分叉与第 4 节情形 C 的强制选择。

### 6.3 前缀恢复的快乐路径与分叉

取 english 公开向量第 2 条
`legal winner thank year wave sausage worth useful legal winner thank yellow`，
把每个词截成前 4 个字母，得到
`lega winn than year wave saus wort usef lega winn than yell`；
实测 12 个前缀在 english 词表中**各自只有一个匹配**，`detect_language`
返回 english，`Mnemonic("english").expand(...)` 逐词还原为原向量句且
`check` 为真；而**未展开的前缀串直接 `check` 为 `False`**。这说明前缀输入的
安全顺序只能是：规范化 → 语言确认 → 受控展开（用户采纳）→ 整句校验 →
派生种子。对照 `flane` 在 czech/portuguese 下展开为不同完整词
（第 5 节 M1），可见语言未确认时展开结果本身就是歧义源。

### 6.4 测试基线

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
# Ran 7 tests ... OK
# 覆盖：test_vectors / test_failed_checksum / test_detection /
#       test_utf8_nfkd / test_to_entropy / test_expand_word / test_expand
```

CI（`.github/workflows/python-package.yml`）在 Python 3.8–3.12 上执行
`python tests/test_mnemonic.py`。

---

## 7. 何时必须让使用者选择语言（明确规则）

出现以下任一条件，恢复界面**不得**自动选定语言并继续资金流程，必须呈现语言选择
（候选来自结构化扇出，而非解析异常文本）：

1. **判别器显式报告歧义**：`detect_language` 抛
   `Language ambiguous between ...`。覆盖共享完整词（`jaguar jaguar`、
   60 个构造句）、无精确票的前缀僵持（`favor finan`、`flane`）、
   跨 token 矛盾证据、以及简繁中文边角向量。
2. **全候选校验出现 ≥2 个合法语言**（决策表情形 C）：包括公开向量的 8 条中文
   边角向量与构造的英/法双通过句。校验和只有 4–8 bit，12 词场景下错误语言
   全词命中时约 1/16 会通过，不能把“check 过了”当作语言唯一的证据。
3. **判别器报告无法识别**：`Language unrecognized for '<token>'`，
   且用户尚未显式指定语言（情形 E）。此时默认英文是危险兜底。
4. **判别结论与校验门仲裁不一致**：`detect` 返回 `L`，但 `valid` 集合是
   另一个语言（或包含多个语言）。以密码学校验结果为准重新走确认流程，
   并向用户展示差异。
5. **输入含前缀/缩写/未确认的自动补全，且展开在语言间分叉**：典型如
   `flane → flanel(czech) / flanela(portuguese)`。在用户逐词确认完整句之前，
   不得用任何语言的 `expand` 结果派生种子。
6. **存在账户侧的语言先验**：钱包账户设置、历史备份语言、用户在本界面手动
   选择过语言——显式选择优先于一切自动猜测（情形 F）。
7. **任何校验失败需要纠错**：`check` 为 False、`to_entropy` 抛
   `Failed checksum`/查词异常、词数不符；进入逐词核对或词表选择，
   不允许“换个语言悄悄重试成功就直接恢复”。
8. **下游使用熵/再编码而非直接种子**：若恢复流程调用 `to_entropy` 后做
   `to_mnemonic` 再编码或直接熵派生，即使只有一个语言 check 通过，也应在
   确认页展示语言（有限校验位提供的是概率保证而非语言身份保证）。

反过来，**可以自动预选（但仍要可见、可改）**的充要条件是：输入为全部完整词
（无未确认前缀）、`detect_language` 唯一返回 `L`、全候选扇出中仅 `L`
`check` 通过、且 `covered` 也仅 `L`。即便满足，恢复确认页也应显示
“助记词语言：English”并提供切换——因为恢复操作关乎资金，且用户最清楚自己
当初使用的词表语言。

---

## 8. 给恢复界面的落地清单与建议回归用例

**流程要点**

- [ ] 输入即做 NFKD + Unicode 空白归一；保留原文用于展示。
- [ ] 语言选择器常驻；自动检测只做预填，不锁定。
- [ ] 提交时执行第 4 节 `evaluate_recovery` 决策表；以 `valid` 集合作为
      “可恢复”的唯一客观依据。
- [ ] 种子只从**用户确认的完整句**派生：`Mnemonic.to_seed(confirmed, passphrase)`；
      口令同样依赖库内 NFKD。
- [ ] 前缀补全仅作建议；用户采纳后整句重新 `check`，通过后才允许派生。
- [ ] 精确捕获 `mnemonic.mnemonic.ConfigurationError`（包顶层未导出）。
- [ ] 日语输入确保 `U+3000` 已归一或向 `to_entropy` 传 token list。
- [ ] 不要解析异常消息中的语言列表（集合顺序不稳定）；候选以扇出结果为准。
- [ ] 不要把 `Mnemonic("english")` 当作异常兜底；自定义 `wordlist=` 时
      词表本身需与 `normalize_string` 的 NFKD 输出同规范（内置词表已在
      `b57a5ad` 中 NFKD 化）。
- [ ] 若产品记录了用户钱包语言，用它作为最高优先级先验。

**建议加入 UI/集成测试的歧义回归样本**

| 样本 | 期望交接行为 |
|---|---|
| `vectors.json` 中 12 语言全部 288 条 | 判别/校验矩阵与第 6.1 节一致；8 条中文边角句必须触发“选择简/繁” |
| `science brave vital fragile stable immense public jaguar machine village festival festival` | en/fr 双 valid → 必须问语言；展示两种熵差异 |
| `angle notable source image bonus opinion panda spatial impact social source abandon` | detect 歧义、仅 en valid → 预选 english + 强制确认 |
| `jaguar jaguar` / `favor finan` / `flane` | 判别歧义 → 语言选择；`flane` 的补全建议随所选语言变化 |
| `lega winn than year wave saus wort usef lega winn than yell` | 前缀串 → 选定 english 后展开等于英文向量句且 check 通过 |
| 日语 `vectors.json['japanese'][1][1]`（含 `U+3000`） | `check`  True；原始串 `to_entropy` 的分隔符坑需在适配层处理 |
| 英文向量句插入双空格 / NFC 与 NFD 两种重音形态 | 归一后均可校验、`to_seed` 相同 |
| `bless cloud wheel regular tiny venue bird web grief security dignity zoo` | 全词命中但校验和失败 → 进入纠错，不得恢复 |

---

## 9. 边界与免责说明

- 本文所有结论与数字针对工作区快照 `b57a5ad` 的实现、词表文件与随仓
  `vectors.json`；分析环境无外部网络，未与上游仓库逐字比对。不同词表版本下
  具体共享词、前缀用例与计数会变化，但**两阶段判别策略、11-bit/校验和结构、
  4–8 bit 碰撞概率、种子的语言无关性以及第 4/7 节的交接与强制选择规则**
  是由 BIP-0039 与本实现确定的不变量。
- BIP39 校验和是完整性校验而非语言身份认证：它能以高概率拒绝损坏/错误输入，
  但在“同一串词被多个词表合法接受”时无仲裁能力；此时要求用户选择语言是
  唯一可靠的终点。
- 库的职责边界到 `Mnemonic` 类为止：`detect_language` 承诺“尽量收敛，
  不能收敛就抛 `ConfigurationError`”，不返回结构化候选，也不提供 UI 或
  恢复编排；候选扇出、交互确认与输入改写安全由应用层承担。
- 第 6.2 节的对抗句由附录 A 的确定性脚本生成，任何人可用相同种子复现；
  文中未修改库代码，全部实验通过 `PYTHONPATH=src` 以只读方式调用现有 API。

---

## 附录 A：本文关键数字的复现脚本

运行测试基线：

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

复现第 6.1 节向量矩阵与第 4 节扇出决策：

```python
import json
from mnemonic import Mnemonic
from mnemonic.mnemonic import ConfigurationError

vectors = json.load(open("vectors.json", encoding="utf-8"))
langs = list(vectors)
m = {l: Mnemonic(l) for l in langs}

for lang, entries in vectors.items():
    for _entropy, sentence, _seed, _xprv in entries:
        try:
            detected = Mnemonic.detect_language(sentence)
        except ConfigurationError:
            detected = "RAISE"
        valid = [l for l in langs if m[l].check(sentence)]
        # 记录 (向量语言, detected, valid)；本文结果：
        # 280 条为 (lang, lang, [lang])；8 条中文边角为
        # (zhS/zhT, RAISE, [chinese_simplified, chinese_traditional])
```

复现第 6.2 节共享词对抗样本（确定性）：

```python
import random, hashlib
from mnemonic import Mnemonic
from mnemonic.mnemonic import ConfigurationError

random.seed(20261206)
en, fr = Mnemonic("english"), Mnemonic("french")
shared = [w for w in en.wordlist if w in set(fr.wordlist)]  # 100 个

def make_shared_valid_sentence():
    while True:
        first11 = [random.choice(shared) for _ in range(11)]
        bits = "".join(f"{en.wordlist.index(w):011b}" for w in first11)
        for w12 in shared:
            j = en.wordlist.index(w12)
            stream = bits + f"{j:011b}"
            entropy = int(stream[:128], 2).to_bytes(16, "big")
            checksum_nibble = hashlib.sha256(entropy).digest()[0] >> 4
            if (j & 0x0F) == checksum_nibble:
                sentence = " ".join(first11 + [w12])
                assert en.check(sentence)
                return sentence

batch = [make_shared_valid_sentence() for _ in range(60)]
for s in batch:
    try:
        Mnemonic.detect_language(s)          # 预期：60/60 抛 en/fr ambiguous
    except ConfigurationError:
        pass
    assert Mnemonic("english").check(s)      # 60/60
    print(Mnemonic("french").check(s), s)    # 约 2/60 为 True（4-bit 碰撞）
```
