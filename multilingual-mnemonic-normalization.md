# 多语种恢复短语的规范化：显示等价 ≠ 种子等价

本文解释本仓库（`python-mnemonic`）中 **分隔符选择**、**Unicode 规范化**、**口令规范化** 分别发生在哪个阶段，并用 BIP-0039 公开标准向量和本地复算的向量说明：

> 屏幕上看起来相同的 12 个词，不保证派生出相同的种子；反过来，看起来相同的字符串也不保证能被解析成相同的熵。

文中所有十六进制值均由本仓库当前代码在本地复算得到（见文末「复现方法」）。

---

## 0. 先厘清三种「等价」

日常说「同一串助记词」其实混了三件不同的事，混用会直接导致钱包恢复失败：

| 概念 | 含义 | 由谁决定 |
|---|---|---|
| **显示等价** (display equivalence) | 在编辑器/终端/屏幕上看起来一样 | 字体、渲染器、字符本身 |
| **词义/熵等价** (lookup equivalence) | 每个词能在给定词表中解析为同一个下标 | 词表内容 + Unicode NFC/NFD/NFKD 形式 |
| **种子等价** (seed equivalence) | `to_seed(mnemonic, passphrase)` 输出字节完全相同 | 整个字符串（含分隔符、隐藏字符）+ 口令 |

本仓库里这三者的判定发生在**不同阶段**，且**没有任何一个阶段同时保证另外两个**。这就是标题的来历。

---

## 1. 实现地图：各阶段在代码中的位置

所有行号指 `src/mnemonic/mnemonic.py`。

| 阶段 | 做什么 | 关键代码 |
|---|---|---|
| **阶段 0 · 词表加载** | 从 `wordlist/<language>.txt` 读 2048 个词，按行 `strip()` | `__init__` `:60-71` |
| **阶段 1 · 分隔符（显示层）** | 日语用 `U+3000` 表意空格连接，其余用 ASCII `U+0020` | `:73`、`to_mnemonic` `:210` |
| **阶段 2 · 解析 / 切分** | 不同入口用**不同**的切分规则（见 §2.3） | `to_entropy` `:155`、`check` `:213`、`expand` `:244`、`detect_language` `:106-108` |
| **阶段 3 · 逐词查找** | 每个词先 `NFKD` 再在词表中查下标 | `to_entropy` `:168`；`check` `:213-219` |
| **阶段 4 · 种子派生** | 对**整串**做 `NFKD`，口令也 `NFKD`，再 PBKDF2 | `to_seed` `:247-256` |

两个容易忽略、但决定行为的结构性事实：

1. **`to_seed` 不切分、不查表、不校验。** 它把整个字符串（含分隔符）当作一个不透明的 UTF-8 字节序列来拉伸。因此「词是否合法」「是哪种语言」对种子毫无影响，**分隔符和隐藏字符却完全影响**。
2. **`to_entropy` 才关心词表与下标。** 「显示相同的词」只有在这里才和「相同熵」扯上关系，而这一步完全绕过 `to_seed`。

---

## 2. 四个阶段详解

### 2.1 阶段 0：词表加载 —— 词表文件本身已是 NFKD

`__init__:63-64` 以 UTF-8 读行并 `strip()`，**不做任何 Unicode 规范化**。规范化的责任转移到了构建词表时的那个提交：

- `git log` 目前只有一个提交 `b57a5ad fix: normalize the words in the wordlist according to NFKD.`
- 本地核验 12 个词表文件，**每个词都满足 `NFKD(word) == word`**：

```text
french.txt    366 个含组合字符的词（如 académie，即分解形式）
japanese.txt  644 个（如 あいだ，浊点作为组合字符）
russian.txt   276 / spanish.txt 334 / turkish.txt 649
korean.txt    2048 个全部是 NFD 分解形式（가격，NFC 会变成 가격）
english / italian / czech / portuguese / 中文两个表：无组合字符
```

含义：

- 词表**存储形式是分解（NFKD）形式**，不是日常看到的 NFC 合成形式。朝鲜语尤其明显：词表里是 `가격`（三个码位），手机输入法通常给 `가격`（一个预组合音节）。
- 正因为阶段 3 会对输入词做 `NFKD`，用户输入 NFC 的 `가격` 仍能命中词表里的 `가격`。
- **但 `wordlist=` 自定义词表不会经过这一步规范化**（`:60` 直接采用传入的 list）。若传入的是 NFC 形式词表，`to_mnemonic` 会生成 NFC 词，而 `to_entropy` 对同表反而查不到（见 §5.4）。

### 2.2 阶段 1：分隔符 —— 只影响显示与「整串哈希」

`:73`：

```python
self.delimiter = "　" if language == "japanese" else " "
```

`to_mnemonic:210` 用 `self.delimiter.join(result)` 拼出结果。因此日语助记词的**规范输出**是 `U+3000` 分隔，其它语言是 ASCII 空格。`vectors.json` 中 `japanese` 条目确实存的是 `　`。

关键点：**分隔符只在生成时选择；解析和派生没有「按语言重选分隔符」这一步。**

- `to_seed` 对整串做 NFKD。`NFKD(U+3000) = U+0020`，所以日语助记词里的表意空格在哈希前统一退化为 ASCII 空格；这使 **U+3000 与 ASCII 空格、NBSP 等在种子层面等价**（见 §4）。
- 但**不是所有「长得像空格」的字符都会被 NFKD 映射**：TAB、换行、`U+200B` 零宽空格、`U+1680` 等 NFKD 不变成 ASCII 空格，于是种子不同（§4）。
- 注意：`language` 同时决定**分隔符**和**默认词表**，即使传入自定义词表，`delimiter` 仍按 `language` 取值（`language="japanese"` + 自定义表 → 仍用 `U+3000`）。

### 2.3 阶段 2：解析 / 切分 —— 四个入口四套规则

这是全仓库最不一致的阶段，也是「显示等价 ≠ 可解析」的主要来源：

| 入口 | 是否先 NFKD | 如何切分 | 后果 |
|---|---|---|---|
| `to_entropy:155`（传字符串） | 否 | `words.split(" ")`，**仅 ASCII 空格** | 日语 `U+3000` 串 → 切出 1 个 token → 直接 `ValueError` |
| `to_entropy:153`（传 list） | 每词 NFKD（`:168`） | 调用方已切好 | 传入已切分的 list 时不受分隔符影响 |
| `check:213` | **是**（`normalize_string` 先做） | 再 `split(" ")` | `U+3000`/NBSP 先变空格→可解析；TAB 仍是 TAB→`check` 返回 `False` |
| `expand:244` | **否** | `split(" ")` | NFC 前缀查不到词表（词表是 NFKD），原样返回前缀，**不会补全** |
| `detect_language:106-108` | 是 | `code.split()`（按任意空白） | 对 TAB 等也宽容；但只做前缀/精确匹配，不做下标解析 |

`to_entropy` 的字符串分支实测：

```text
jp.to_entropy("あいこくしん　あいこくしん　…")   -> ValueError: Number of words ... (1)
jp.to_entropy("あいこくしん あいこくしん …")       -> bytearray(b'\x00'*16)
jp.to_entropy(code.split("　"))                -> bytearray(b'\x00'*16)
```

而 `check` 因为先 NFKD，`U+3000` 与 ASCII 空格的串都返回 `True`，TAB 串返回 `False`。

### 2.4 阶段 3：逐词查找 —— 在这里，显示等价才第一次变成熵等价

`to_entropy:168`：

```python
ndx = self.wordlist.index(self.normalize_string(word))
```

即：**每个词单独 NFKD 后再查表**。于是同一「显示词」的不同 Unicode 形式会被合并：

- `NFC ↔ NFD ↔ NFKD ↔ NFKC` 的各种形式（对同一可见字形）→ 同一下标；
- 兼容字符也会合并：`㍍`(U+334D) `NFKD` 后是 `メートル`，`ﬁ` → `fi`，全角 `Ｋ` → `K`。

但 NFKD **不会**合并所有长得像的东西。以下在阶段 3 仍视为不同词：

```text
ß vs ss                        不相等   （NFKD 不分解 ß）
西里尔 ѕ(U+0455) vs 拉丁 s     不相等   （不同字母，视觉同形）
土耳其 İ vs I                  不相等
```

还有一个实现瑕疵：`list.index` 找不到时**抛 `ValueError`**，不会返回 `-1`，所以紧随其后的 `if ndx < 0` 和 `LookupError(...)` 分支是死代码，错误信息以 `ValueError: '<word>' is not in list` 形式出现。

### 2.5 阶段 4：种子派生 —— 只有 NFKD，没有 trim、没有大小写折叠

`to_seed:247-256`：

```python
mnemonic   = cls.normalize_string(mnemonic)      # NFKD(整串，含分隔符)
passphrase = cls.normalize_string(passphrase)    # NFKD(口令)
passphrase = "mnemonic" + passphrase             # ASCII 前缀在 NFKD 之后拼接
stretched  = hashlib.pbkdf2_hmac("sha512",
                                 mnemonic.encode("utf-8"),
                                 passphrase.encode("utf-8"),
                                 2048)            # BIP-0039 参数
return stretched[:64]
```

要点：

1. **规范化对象是整串**，不是逐词。所以分隔符/隐藏字符直接进入 PBKDF2 的 password。
2. **口令只做 NFKD**：不 `strip()`、不 `lower()`、不做任何「看起来一样」的等价折叠。`"Secret" ≠ "secret"`，`"" ≠ " "`，`" secret " ≠ "secret"`（实测种子各不同，见 §4）。
3. 前缀 `"mnemonic"` 是在 NFKD **之后**加的；这样即使口令以兼容字符开头，前缀也不会被意外分解。
4. 盐 = `"mnemonic" + NFKD(passphrase)` 的 UTF-8；PBKDF2-HMAC-SHA512，2048 轮，取前 64 字节。

---

## 3. 公开标准向量（BIP-0039）

BIP-0039 的官方向量恰好把上面每个阶段都摆在同一张表里。以下数值由本仓库代码复算，且与公开标准值一致。

### 3.1 英文零熵向量（口令 `TREZOR`）

| 字段 | 值 |
|---|---|
| entropy | `00000000000000000000000000000000` |
| mnemonic | `abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about` |
| passphrase | `TREZOR` |
| seed | `c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04` |

### 3.2 日语零熵向量（口令含兼容字符，最能暴露各阶段）

| 字段 | 值 |
|---|---|
| entropy | `00000000000000000000000000000000` |
| mnemonic（**U+3000 分隔**） | `あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あいこくしん　あおぞら` |
| passphrase（输入） | `㍍ガバヴァぱばぐゞちぢ十人十色` |
| passphrase（NFKD 后） | `メートルガバヴァぱばぐゞちぢ十人十色` |
| seed | `a262d6fb6122ecf45be09c50492b31f92e9beb7d9a845987a02cefda57a15f9c467a17872029a9e92299b5cbdf306e3a0ee620245cbd508959b6cb7ca637bd55` |

这一行同时演示了四件事：

- `㍍`(U+334D) 是「平方米」的**兼容字符**，只有 NFKD 才把它展开成 `メートル`——这是**阶段 4（口令）**的规范化；
- `ガバヴァぱばぐゞちぢ` 里的半角/兼容假名与浊点同样在阶段 4 被 NFKD 统一；`ヾ`（`ゝ`+组合浊点）也要靠 NFKD 才能对齐；
- 助记词里的 `U+3000` 在阶段 4 被 NFKD 退化为 ASCII 空格（`to_seed` 桌面上看不到，但哈希里确实换了字符）；
- 助记词的词形（`あいこくしん` 等）在**阶段 3** 被逐词 NFKD 才能命中词表里的分解形式。

**口令的 NFKD 是恢复的必要条件**：同一口令若分别用 NFC、NFD、NFKC、NFKD 形式拼写，`normalize_string` 都会把它们统一到 NFKD，种子完全相同（`test_utf8_nfkd` 正是验证这一点）。但只要有一个字符**NFKD 不合并**（例如把拉丁 `s` 误打成西里尔 `ѕ`），种子就不同。

### 3.3 同一串、不同词的「斜对角」向量

英文与法文词表有 100 个词重叠（`abandon`、`angle`……），但**下标不同**（`abandon` 在英文是 0，在法文是 1）。随机搜索到一个在两个词表里都通过校验和短语：

```text
civil festival festival palace rival concert distance panda junior unique spatial science
  english.to_entropy -> 298aa554cf9baa5d4fecfb793db34260
  french .to_entropy -> 326cb196583d0e6d11ed8888be7386eb
```

- **显示完全相同**，`to_seed` 也完全相同（因为 `to_seed` 只认字符串、不知道语言）；
- 但**熵不同**：同一串字符在两个语言里代表不同的 128 位熵。

也就是说：`to_seed` 层面的「同串→同种子」成立，但「同词→同熵」**不**成立。反向推论更重要——如果用户是用「熵 → 按某语言生成」这条链路，那么不同语言可能生成出**显示相同**的短语，却对应不同熵、且都能各自通过各自词表的校验。恢复时**只比较显示的词**无法区分这两种历史。

---

## 4. 显示等价 vs 种子等价：实测矩阵

以下种子前缀均以英文零熵助记词为基准（规范种子 `5eb00bbddcf069084889a8ab…`，口令为空）。

### 4.1 NFKD 会合并 → 种子相同（显示也相同或极相似）

| 改动 | 是否 NFKD→ASCII 空格 | 种子前缀 | 与基准相同 |
|---|---|---|---|
| `U+3000` 表意空格作分隔（日语规范写法） | 是 | `5eb00bbd…` | ✅ |
| `U+00A0` NBSP 作分隔 | 是 | `5eb00bbd…` | ✅ |
| `U+2007` 数字空格 / `U+202F` 窄 NBSP / `U+2000–200A` 等 Zs | 是 | `5eb00bbd…` | ✅ |
| 助记词整体写为 NFC / NFD / NFKC / NFKD 任一形式 | 是 | `5eb00bbd…` | ✅ |
| 朝鲜语词写成 NFC `가격`（词表存 NFD） | 逐词 NFKD 命中 | 与 NFD 写法同 | ✅（种子；查表也 ✅） |

> 上表「合并」副作用：粘贴时把日语分隔符变成普通空格、或把 NBSP 混进来，只要整体仍是一个「空白词」，**恢复不受影响**。这是 NFKD 带来的真实便利。

### 4.2 NFKD 不合并 → 种子不同（显示几乎相同）

| 改动 | 种子前缀 | 与基准相同 |
|---|---|---|
| 用 TAB 代替一个空格 | `b64b62ce…` | ❌ |
| 用换行代替一个空格 | `48332eca…` | ❌ |
| 连续两个空格 | `1525a8d0…` | ❌ |
| 开头多一个空格 | `6ec9cd47…` | ❌ |
| 结尾多一个空格 | `afbd3450…` | ❌ |
| 在空格旁插入 `U+200B` 零宽空格（肉眼不可见） | `cdf610d7…` | ❌ |
| 把空格换成 `U+1680` OGHAM SPACE MARK | `c3dc37c3…` | ❌ |

说明：`Zs` 类里绝大多数空白在 NFKD 下退化为空格，**唯独 `U+1680`** 不退化；而 TAB/换行/零宽字符本就不是可被 NFKD 折叠的「空格变体」。这些差异在屏幕上基本看不出来，却直接改变 PBKDF2 的 password。

> 注意与 §2.3 的解析层区别：若零宽字符**替换**了分隔符（而不是与空格并存），字符串会变成 11 个 ASCII 空格分隔的 token 加上零宽残留，`to_entropy`/`check` 会因此判为词数或词形非法；上表只讨论 `to_seed`（它不切分，故仍能出种子）。

### 4.3 口令：仅 NFKD，其余一律不折叠

| 口令 | NFKD 后是否相同 | 种子前缀 |
|---|---|---|
| `""` | — | `5eb00bbd…` |
| `" "`（一个空格） | 否（不去空白） | `15fd337a…` |
| `"Secret"` | 否（不折叠大小写） | `2dd78baa…` |
| `"secret"` | 否 | `bda9b8a8…` |
| `" secret "` | 否（不 trim） | `0be0a7ac…` |
| `"secret"` vs 西里尔首字母 `"ѕecret"` | 否（NFKD 不解决同形字） | 不同 |

结论：口令必须**逐字符**复现；NFKD 只抹平「同一字符的不同编码形式」，抹不平空格、大小写和同形异码。

### 4.4 解析层（`check` / `to_entropy` / `expand`）的错配

| 输入 | `check` | `to_entropy(str)` | `expand` | 说明 |
|---|---|---|---|---|
| 日语规范写法（`U+3000` 分隔） | ✅ | ❌ `ValueError`（`split(" ")` 切出 1 个 token） | 不报错但**不补全**（`split(" ")` 失败后整串当作一个前缀原样返回） | 见 §2.3 |
| 日语改用 ASCII 空格 | ✅ | ✅ | ✅ | |
| 日语改用 TAB | ❌（NFKD 不改 TAB） | ❌ | 不切分 → 原样返回 | |
| 法文词写成 NFC（词表是 NFKD） | ✅（`check` 先 NFKD） | ✅（逐词 NFKD） | ❌ 前缀查不到，原样返回 | `expand` 无规范化 |

上述表格的重点：**`expand` 是唯一既不规范化输入、也用「不报错地返回原串」掩盖问题的前缀补全入口**。它和 `check`/`to_entropy` 对同一输入的宽容程度不同，因此不能拿一个的结果推断另一个。

---

## 5. 容易踩的坑（按后果排序）

### 5.1 `to_seed` 不校验 → 错一个不可见字符，种子照常产出，但不是原来的钱包
正因为 `to_seed` 不切分、不查表，`Mnemonic.to_seed("hello world")` 也会安静地返回 64 字节。恢复软件如果不比较「熵」或 `check` 结果，无法发现分隔符/隐藏字符被改动。**应在派生种子前先做熵级校验。**

### 5.2 「同词跨语言」不是同语义
同一条短语可能在英文、法文（乃至其它共享词表）里都通过校验和，但熵不同（§3.3）。**判断两条恢复短语是否等价，不能只比较显示的词，要比较 `to_entropy` 结果或「熵 + 语言」。**

### 5.3 日语助记词的字符串入口
`to_entropy` 的字符串分支只按 ASCII 空格切分。把标准日语助记词（`U+3000` 分隔）直接传给 `Mnemonic("japanese").to_entropy(str)` 会失败；要么先 `split("　")` 传 list，要么把分隔符换成空格。这是**解析层**问题，与**种子层**无关——种子层对 `U+3000` 是宽容的（NFKD）。

### 5.4 自定义词表不做 NFKD
`__init__:60` 直接接受 `wordlist=`，不规范化。传入 NFC 形式的朝鲜语词表、再用**内置 NFD 表**生成的短语去解析时：

```text
Mnemonic("korean", wordlist=[NFC 形式]).to_entropy(<内置 NFD 表生成的短语>)
-> ValueError: '가격' is not in list
```

原因：`to_entropy` 把输入逐词 `NFKD`（仍是 NFD 形式 `가격`），而自定义表里存的是 NFC（`가격`），两边形式不一致。**自定义词表必须自行按 NFKD 预规范化，并保持与内置表一致。**

### 5.5 `expand` 不做规范化
`expand:244` 直接 `split(" ")` 并调用 `expand_word`，后者只做 `startswith`。用 NFC 前缀去补全 NFKD 词表会**静默不补全**（返回原前缀，不报错）。自动补全 UI 如果使用 `expand`，应先把输入 `NFKD`。

### 5.6 `detect_language` 是「前缀 + 精确」语义，不是「下标」
它按空白切分、逐词做 `startswith`，最后要求唯一语言或唯一精确匹配（`:106-128`）。因此同一串「缩写」可能被判成不同语言；它与 `to_entropy` 的**逐词 NFKD** 是两条独立逻辑，不能互相当作验证。

### 5.7 死代码
`to_entropy:169-170` 的 `if ndx < 0` / `LookupError` 不可达（`list.index` 抛 `ValueError`）。排错时看到的错误是 `ValueError`，不是自定义的 `LookupError`。

---

## 6. 操作建议（可直接当作检查清单）

**存储 / 展示**
1. 只存**规范化后的字符串**：先 `NFKD(整串)`，再把所有 `Zs` 空白统一成单个 ASCII 空格、去掉首尾空白。日语可以保留 `U+3000` 作展示，但**入库/派生用 ASCII 空格**即可（两者在种子层等价）。
2. 拒绝/剔除 `U+200B`、`U+FEFF`、`U+2060`、`U+180E`、TAB、换行等**不可见或非空白的间隔字符**；不要依赖 NFKD 处理它们。
3. 词表务必是 NFKD 形式（内置 12 个表已满足：本地核验全部 `NFKD(w)==w`）。

**校验 / 恢复**
4. 先 `check(mnemonic)`（它会 NFKD 再按 ASCII 空格切分），再 `to_entropy` 与期望熵比对；**不要**直接比较「显示的词」或直接用 `to_seed` 判等。
5. 判断两条恢复短语是否等价：比较 `to_entropy(list)` 的熵字节，并显式记录语言。仅比较字符串会漏掉「同词不同语言」。
6. 口令：按**逐字符**录入并 `NFKD`；不要 trim、不要 lower、不要自动「纠正」同形字。口令中的兼容字符（如 `㍍`）只有靠 NFKD 才能对齐标准向量。
7. `expand`/`detect_language`/字符串版 `to_entropy` 与 `check` 的宽容度不同（见 §4.4）。自动补全与语言识别应在调用前统一 `NFKD`，不要拿一个入口的结果当作另一个入口的验证。
8. 自定义词表先 `[normalize_string(w) for w in list]` 再传入（§5.4）。

---

## 7. 复现方法

```bash
# 仅本仓库与标准库，不联网
PYTHONPATH=src python3 - <<'PY'
from mnemonic import Mnemonic
import unicodedata as u

jp = Mnemonic("japanese")
code = jp.to_mnemonic(bytes(16))                       # 使用 U+3000 分隔
pp = "㍍ガバヴァぱばぐゞちぢ十人十色"
print(repr(u.normalize("NFKD", pp)))                   # -> メートルガバヴァ…
print(Mnemonic.to_seed(code, pp).hex())                # -> a262d6fb…（BIP-0039 日语向量）

en = Mnemonic("english")
base = en.to_mnemonic(bytes(16))
for label, s in [
    ("canonical", base),
    ("U+3000",    base.replace(" ", "　")),        # 与 canonical 同种子
    ("NBSP",      base.replace(" ", " ")),        # 与 canonical 同种子
    ("TAB",       base.replace(" ", "\t", 1)),         # 种子不同
    ("double",    base.replace(" ", "  ", 1)),         # 种子不同
]:
    print(f"{label:10s} {Mnemonic.to_seed(s).hex()[:16]}")
PY
```

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v   # 7 个测试全过
```

---

## 8. 一句话总结

- **分隔符**属于「显示层」（阶段 1），但经 `NFKD` 后会影响「整串哈希」（阶段 4）；`U+3000`/NBSP 等会退化为空格而**种子等价**，TAB/零宽字符等不会。
- **Unicode 规范化**在阶段 3（逐词查表，只用于 `to_entropy`/`check`）与阶段 4（整串 + 口令）**各做一次，语义不同**。
- **口令规范化**只在阶段 4，且**仅做 NFKD**：不 trim、不折叠大小写、不解决同形字。
- 因此：**显示等价 ≠ 熵等价 ≠ 种子等价**。判断恢复是否成功，必须在「熵 + 语言」层面比较，而不是比较屏幕上看到的词。

---

## 参考

- BIP-0039：Mnemonic code for generating deterministic keys — <https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki>
- BIP-0039（Bitcoin Wiki 镜像）— <https://en.bitcoin.it/wiki/BIP_0039>
- Unicode Standard Annex #15: Unicode Normalization Forms — <https://www.unicode.org/reports/tr15/>
- 本仓库代码：`src/mnemonic/mnemonic.py`（`normalize_string` :84、`to_entropy` :153、`check` :212、`expand` :243、`to_seed` :247）；词表规范化提交 `b57a5ad`。

> 说明：本环境的外网抓取被安全策略拦截，未能直接引用 BIP-0039 网页原文；上文向量均用本仓库实现本地复算，且与本实现测试套件（`test_vectors`、`test_utf8_nfkd`）一致。
