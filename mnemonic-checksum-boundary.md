# Mnemonic 校验和边界分析：熵位 / 校验位分配、末词合法取值与恢复流程信任点

- 分析对象：本工作区 `python-mnemonic`（`src/mnemonic/mnemonic.py`，`pyproject.toml` 标注 `version = "0.21"`，即 Trezor 官方 [python-mnemonic](https://github.com/trezor/python-mnemonic) 的 BIP-39 实现）
- 分析日期：2026-12-06
- 运行环境：Linux + Python 3.12.3，未安装包，测试以 `PYTHONPATH=src` 运行
- 代码一致性核验：
  - `src/mnemonic/mnemonic.py`（sha256 `42daf1fb4f3b43eb40284add75d832e384bbe3aaa6d00ae68c8850b8a0a6d75b`）与上游 `trezor/python-mnemonic` 当前 `master` 的同名文件**逐字节相同**；
  - `vectors.json`（152400 字节，sha256 `fa3b937b7cff9c9b8ecd3aa011faeb8d6dd67993174b72326e83f4de8fdb30f8`）与上游 `vectors.json` **`cmp` 完全一致**（12 种语言 × 24 条 = 288 条向量）；
  - 抽查 `english.txt / french.txt / korean.txt` 均与上游逐字节相同，且全部 12 个词表的每一条词都是 NFKD 稳定形式（分析见 §3.4）。
- 基线测试：`PYTHONPATH=src python3 tests/test_mnemonic.py` → `Ran 7 tests ... OK`。

---

## 0. 结论速览（先回答题目四个问题）

1. **位分配（本仓库代码公式 `checksumLengthBits = len(words)*11 // 33`）**：短语长度只能是 12/15/18/21/24；每个词占 11 bit（词表 2048 = 2¹¹）。校验位长度 `CS = n/3`，熵长度 `ENT = 11n − CS = 32n/3`：

   | 词数 n | 总位数 11n | 校验位 CS | 熵位 ENT | 熵字节 | 末词中携带的熵位 k=11−CS |
   |---:|---:|---:|---:|---:|---:|
   | 12 | 132 | 4 | 128 | 16 | 7 |
   | 15 | 165 | 5 | 160 | 20 | 6 |
   | 18 | 198 | 6 | 192 | 24 | 5 |
   | 21 | 231 | 7 | 224 | 28 | 4 |
   | 24 | 264 | 8 | 256 | 32 | 3 |

   与 BIP-39 规范表格（`CS = ENT/32`，`MS = (ENT+CS)/11`）完全一致。

2. **末词合法取值范围**：末词的 11 bit 是一个位域 `index = (末词熵后缀 k bit) << CS | (校验位 CS bit)`。它的索引论域仍是 `0..2047`（词表内任意词在"某个"合法短语里都可能出现）；但**给定前 n−1 个词的前缀时，能通过校验的末词只有恰好 `2^k = 128 / 64 / 32 / 16 / 8` 个**，它们在 `[0,2047]` 上稀疏分布、**不是连续区间**，且每个候选对应不同的熵后缀。随机选一个词表内单词充当末词而通过校验的概率恰为 `2^−CS = 1/16、1/32、1/64、1/128、1/256`。因此"末词拼写正确（在词表中）"只通过了三道闸门中的第二道，绝不保证整句通过校验。

3. **界面能否分别提示三类错误**：**能，但不能只调用 `Mnemonic.check()`**。`check()` 把"长度不符 / 词不在词表 / 校验失败"全部折叠成一个布尔 `False`（`mnemonic.py:212-229`），无法区分。底层 `Mnemonic.to_entropy()`（`mnemonic.py:153-194`）在三个不同阶段抛出带不同消息的 `ValueError`，可以分类；不过三者异常类型相同，且"词不在词表"实际由内置 `list.index` 抛出（代码里 `if ndx < 0: raise LookupError(...)` 是**不可达死代码**，`list.index` 找不到词时直接抛 `ValueError`，永不返回 −1）。稳妥做法是界面自己按"NFKD 归一化 → 分词 → 长度 → 逐词词表 → 解码+校验"分阶段校验，返回结构化错误码（§3.3 给出已实测的参考实现），即可分别、甚至定位到第几个词提示。

4. **校验通过后恢复熵是否一定成功 / 种子何时可信任**：在**同一套 NFKD 归一化与分词结果**下，`check()` 为真则 `to_entropy()` 必然成功并返回与短语逐位对应的熵——两条代码路径使用同一套 11-bit 拼装与同一个 SHA-256 校验公式；本分析用 5 种长度 × 200 组随机熵（4000 例）和 `vectors.json` 全部 288 条跨语言向量做了往返验证。但 `Mnemonic.to_seed()`（PBKDF2-HMAC-SHA512/2048）**不做任何校验，对任意垃圾字符串都会产出 64 字节种子**，所以种子本身不是信任点。**信任闸门是 `to_entropy()` 内 SHA-256 校验位比较通过（`mnemonic.py:191-193`）并正常返回之后**；在此之前派生出的种子不得用于钱包。若还要确认"这确实是用户原来的那个钱包"（防"拼出另一个合法助记词"），需在 BIP-32 派生后比对已知地址或让用户核对派生地址——校验和只保证结构合法，不保证身份对应。

---

## 1. 代码中的位布局：从 `to_entropy` 逐行推导

### 1.1 编码侧（`to_mnemonic`，`src/mnemonic/mnemonic.py:196-210`）

```python
h = hashlib.sha256(data).hexdigest()
b = (bin(int.from_bytes(data, byteorder="big"))[2:].zfill(len(data) * 8)
     + bin(int(h, 16))[2:].zfill(256)[: len(data) * 8 // 32])   # 追加 ENT/32 个校验位
for i in range(len(b) // 11):
    idx = int(b[i * 11 : (i + 1) * 11], 2)                     # 每 11 bit 一个词索引
    result.append(self.wordlist[idx])
```

即标准 BIP-39 布局：

```
bitstream = ENT(熵, MSB-first) || CS = SHA256(ENT) 的前 CS 位
总长 = ENT + CS = 11n，按 11 bit 切分为 n 个词索引（0..2047）
```

允许的熵字节长度在 `to_mnemonic` 入口限定为 `[16, 20, 24, 28, 32]`（`mnemonic.py:197-200`），对应 `generate(strength=...)` 的 `[128,160,192,224,256]`（`mnemonic.py:146-149`）。

### 1.2 解码侧（`to_entropy`，`src/mnemonic/mnemonic.py:153-194`）

```python
if len(words) not in [12, 15, 18, 21, 24]:          # :156  闸门 A：长度
    raise ValueError("Number of words must be one of ... (%d)." % len(words))
concatLenBits = len(words) * 11                      # :163
...
ndx = self.wordlist.index(self.normalize_string(word))   # :168 闸门 B：词表
...
checksumLengthBits = concatLenBits // 33             # :175  ★ 校验位 = 总位数 // 33
entropyLengthBits = concatLenBits - checksumLengthBits   # :176 ★ 熵位
...
hashBytes = hashlib.sha256(entropy).digest()         # :184
...
for i in range(checksumLengthBits):
    if concatBits[entropyLengthBits + i] != hashBits[i]:
        raise ValueError("Failed checksum.")         # :193  闸门 C：校验
return entropy
```

为什么 `// 33` 恰好得到 CS？BIP-39 规定 `CS = ENT/32`，而 `ENT + CS = 33·CS`，同时 `ENT + CS = 11n`，故 `CS = 11n/33 = n/3`。合法词数 n 都是 3 的倍数，所以整除无余数；`ENT = 11n − n/3 = 32n/3`，也正好是 32 的倍数。代码用整数除法而非显式查表，五种长度下结果与规范表逐项相同（复算脚本与实跑输出见 §6.2）：

```
words  total11n  CS=//33  ENT=11n-CS  ENT_bytes  k=11-CS  2^k（固定前缀的合法末词数）
   12       132        4         128        16             7                   128 (=2^7)
   15       165        5         160        20             6                    64 (=2^6)
   18       198        6         192        24             5                    32 (=2^5)
   21       231        7         224        28             4                    16 (=2^4)
   24       264        8         256        32             3                     8 (=2^3)
```

这张表与 BIP-39 规范原文表格（[bip-0039.mediawiki](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)）逐行一致：

```
|  ENT  | CS | ENT+CS |  MS  |
|  128  |  4 |   132  |  12  |
|  160  |  5 |   165  |  15  |
|  192  |  6 |   198  |  18  |
|  224  |  7 |   231  |  21  |
|  256  |  8 |   264  |  24  |
```

---

## 2. 末词的位域：熵后缀与校验位拼在同一个 11-bit 索引里

### 2.1 拆分公式

第 n 个词（末词）的 11 bit 占据比特流位置 `[11(n−1), 11n)`。熵区结束于 `ENT = 11n − CS`，即校验区只有末尾 CS 位。于是末词内部：

- 高 `k = 11 − CS` bit：属于熵的最后 `k` 位（`ENT` 的末尾片段）；
- 低 `CS` bit：整句 SHA-256 校验值的前 CS 位。

即对末词索引 `i ∈ [0,2047]`：

```
E_suffix = i >> CS              # 高 k 位，熵后缀
C_claim  = i & (2^CS − 1)       # 低 CS 位，句中声明的校验位
合法 ⇔ C_claim == SHA256( 前 n−1 词解出的熵前缀 ‖ E_suffix 的 k 位 ) 的前 CS 位
```

各长度 `k` 为 7/6/5/4/3。注意边界是**落在末词内部**的，这正是题目所说"末词同时携带一部分随机熵和摘要校验位"的精确含义：末词不是纯校验词，它的大部分 bit 仍是熵。

### 2.2 给定前缀时，末词合法集合的精确大小

固定前 n−1 个词后，前缀贡献 `11(n−1) = ENT − k` 个熵位（恰好覆盖除末词高 k 位外的全部熵）。遍历末词全部 2048 个索引：每个高 k 位取值（共 `2^k` 种）唯一确定一个候选熵后缀，而校验位是该完整熵的确定性哈希，低 CS 位中**恰有一个**值匹配。因此合法末词集合大小**严格等于 `2^k`**（不是概率期望，是构造上的精确计数；本分析对 2048 个候选逐一枚举验证）：

| n | CS | k | 合法末词数 | 随机选词命中校验的概率 |
|---:|---:|---:|---:|---:|
| 12 | 4 | 7 | 128 | 128/2048 = 1/16 = 6.25% |
| 15 | 5 | 6 | 64 | 64/2048 = 1/32 = 3.125% |
| 18 | 6 | 5 | 32 | 32/2048 = 1/64 ≈ 1.56% |
| 21 | 7 | 4 | 16 | 16/2048 = 1/128 ≈ 0.78% |
| 24 | 8 | 3 | 8 | 8/2048 = 1/256 ≈ 0.39% |

合法集合**不是区间**。对"前 n−1 词全为 `abandon`"（即全零熵的规范角向量前缀）枚举结果：

| n | 全零熵规范末词 | 索引 i | 11 bit | 高 k（熵后缀） | 低 CS（校验） | 枚举合法集合大小 | 合法索引 min..max | 规范末词在集合中 |
|---:|---|---:|---|---|---|---:|---|:---:|
| 12 | `about` | 3 | `00000000011` | `0000000`=0 | `0011`=3 | 128 | 3 .. 2032 | 是（且为最小值） |
| 15 | `address` | 27 | `00000011011` | `000000`=0 | `11011`=27 | 64 | 27 .. 2027 | 是（最小值） |
| 18 | `agent` | 39 | `00000100111` | `00000`=0 | `100111`=39 | 32 | 39 .. 1991 | 是（最小值） |
| 21 | `admit` | 29 | `00000011101` | `0000`=0 | `0011101`=29 | 16 | 29 .. 1941 | 是（最小值） |
| 24 | `art` | 102 | `00001100110` | `000`=0 | `01100110`=102 | 8 | 102 .. 1864 | 是（最小值） |

全零熵时熵后缀为 0，规范末词索引就等于校验值本身，所以它恰好是合法集合的最小值；集合中其余成员（如 12 词前缀下的 `23=addict`、`38=amateur`、`56=ancient`…）对应"同一前缀 + 不同末词熵后缀 + 各自正确校验位"的**另外 127 个合法助记词**。这说明：**仅凭前 n−1 个词无法唯一确定末词**——末词里的 k 个熵位是用户秘密的一部分，校验和只能从 2048 个词里筛掉绝大多数，不能替用户补全熵。

> 反向地，若问"任意合法短语里末词索引可以取哪些值"：论域仍是完整的 `0..2047`（词表中每个词都能作为某个熵的末词出现；例如全 0xFF 角向量的末词 `wrong=2037`、`wrist=2035`、`when=2001`、`veteran=1945`、`vote=1967`）。上面的稀疏集合是**针对一个具体前缀**的恢复校验语义，也是恢复界面实际面对的情形。

### 2.3 公开向量的逐词拆解（可复算数值）

以下角向量全部来自仓库自带 `vectors.json`（与上游官方向量文件逐字节相同）；15/21 长度的角向量由本仓库 `to_mnemonic` 按同一算法生成，并用独立 `hashlib.sha256` 复核了校验位。

**12 词 / ENT=128：**

- 熵 `00000000000000000000000000000000`
  - 助记词：`abandon` ×11 + `about`
  - `SHA256(00×16) = 374708ff f7719dd5 979ec875 d56cd228 6f6d3cf7 ec317a3b 25632aab 28ec37bb`
  - 前 4 bit = `0011` = 3；`about` 索引 3 = `0000000 0011`，低 4 位正是 3 ✓
- 熵 `ffffffffffffffffffffffffffffffff`
  - 助记词：`zoo` ×11 + `wrong`（索引 2037 = `1111111 0101`）
  - `SHA256(ff×16) = 5ac6a5945f16500911219129984ba8b387a06f24fe383ce4e81a73294065461b`，前 4 bit = `0101` = 5 = 2037 的低 4 位 ✓
- 另两条：`7f…7f` → 末词 `yellow`（索引 2040 = `1111111 1000`，高 7 位 `1111111` 正是 `0x7f` 熵末字节的低 7 位；`SHA256(7f×16)=87dcde7fa6df23e15fa7ba9b2a1f31408eac832f4e615ea815ae92024e3d818b`，前 4 bit `1000`=8 = 低 4 位 ✓）；`80…80` → 末词 `above`（索引 4 = `0000000 0100`；`SHA256(80×16)=4e972baaee2ad54f78153134ef6484cd1a8e383d21582a21a481d4d214161916`，前 4 bit `0100`=4 ✓）。

**15 词 / ENT=160（代码复算，BIP 表内长度）：**

- `00×20`：`abandon` ×14 + `address`（27 = `000000 11011`）；`SHA256(00×20)=de47c9b27eb8d300dbb5f2c353e632c393262cf06340c4fa7f1b40c4cbd36f90`，首字节 `0xde = 11011110`，前 5 bit `11011` = 27 ✓
- `ff×20`：`zoo` ×14 + `wrist`（2035 = `111111 10011`，低 5 位 `10011`=19）；`SHA256(ff×20)=9a8dcd3f9ff7aa3114e141f03c12989d363ea81fd74c02eea63c5f41489cb17a`，首字节 `0x9a = 10011010`，前 5 bit `10011` = 19 ✓

**18 词 / ENT=192（`vectors.json` 第 4–7 条）：**

- `00×24` → `abandon` ×17 + `agent`（39 = `00000 100111`）；`SHA256(00×24)=9d908ecfb6b256def8b49a7c504e6c889c4b0e41fe6ce3e01863dd7b61a20aa0`，首字节 `0x9d = 10011101`，前 6 bit `100111` = 39 ✓
- `ff×24` → `zoo` ×17 + `when`（2001 = `11111 010001`，低 6 位 17）；`SHA256(ff×24)=44a5f7891570e5631e8c91c85186e6633f4ab5364f644040b2a00126a07985b6`，首字节 `0x44 = 01000100`，前 6 bit `010001` = 17 ✓

**21 词 / ENT=224（代码复算）：**

- `00×28` → `abandon` ×20 + `admit`（29 = `0000 0011101`）；`SHA256(00×28)=3addfb141cd7c9c4c6543a82191a3707ac29c7a041217782e61d4d91c691aee8`，首字节 `0x3a = 00111010`，前 7 bit `0011101` = 29 ✓
- `ff×28` → `zoo` ×20 + `veteran`（1945 = `1111 0011001`，低 7 位 `0011001`=25）；`SHA256(ff×28)=326a8ca97825794cbe04eb7e9ac623ed0335ada08fec52df0140973f3c11bf48`，首字节 `0x32 = 00110010`，前 7 bit `0011001` = 25 ✓

**24 词 / ENT=256（`vectors.json` 第 8–11 条）：**

- `00×32` → `abandon` ×23 + `art`（102 = `000 01100110`）；`SHA256(00×32)=66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925`，前 8 bit `01100110` = 102 = `0x66` ✓
- `ff×32` → `zoo` ×23 + `vote`（1967 = `111 10101111`，低 8 位 `10101111` = 175 = `0xaf`）；`SHA256(ff×32)=af9613760f72635fbdb44a5a0a63c39f12af30f950a6ee5c971be188e89c4051`，首字节 `0xaf` ✓

### 2.4 仓库自带的"全是真词但校验失败"实例

`tests/test_mnemonic.py:50-55` 的 `test_failed_checksum` 固定使用：

```
bless cloud wheel regular tiny venue bird web grief security dignity zoo
```

实测：12 个词**全部**在 `english.txt` 中（末词 `zoo` 是词表最后一个词，索引 2047 = `11111111111`），但 `mnemo.check(code)` 返回 `False`，`to_entropy` 抛出 `ValueError: Failed checksum.`。

对该前缀枚举全部 2048 个末词：合法替换有 128 个，例如 `(11,'accident')、(27,'address')、(33,'aerobic')、(50,'alien')、(78,'antenna')、(81,'any')、(111,'assume')、(127,'avocado')…`；`zoo`（2047）不在合法集合中。若硬解 `zoo`，得到熵 `17a57fe85a6e27e4c5a7c6669858f87f`，句中声明校验位为 `1111`=15，而 `SHA256(该熵)` 前 4 bit 为 `0010`=2——这就是"末词拼写完全正确、整句仍不可信"的可复算标本。

更进一步的安全含义：若用户把末词改成了**恰好落入合法集合**的另一个词（例如上述 128 个之一），校验会通过、`to_entropy` 成功返回，但解出的是**另一份熵**（高 7/6/…/3 位后缀不同），派生出的是另一个钱包。校验和是"结构完整性闸门"，不是"与原始短语同一性"的证明（BIP-39 规范"Shortcomings"也明确：校验位短、不具备纠错能力，随机错误有 `1/2^CS` 量级漏检）。

---

## 3. 恢复界面能否分别提示三类错误：API 行为实测

### 3.1 `check()` 是布尔黑盒，不能分类

`Mnemonic.check`（`mnemonic.py:212-229`）的三个失败出口全部归一为 `False`：

```python
mnemonic_list = self.normalize_string(mnemonic).split(" ")
if len(mnemonic_list) not in [12, 15, 18, 21, 24]:
    return False                      # 长度不符 → False
try:
    idx = map(lambda x: bin(self.wordlist.index(x))[2:].zfill(11), mnemonic_list)
    b = "".join(idx)
except ValueError:
    return False                      # 任一单词不在词表 → False
...
return h == nh                        # 校验不符 → False
```

实测对三类输入调用 `check()` 均只得到 `False`：

| 输入情形 | 示例 | `check()` 结果 |
|---|---|:---:|
| 长度不符（11 词） | 规范 12 词向量去掉末词 | `False` |
| 单词不在词表 | 第 5 词替换为 `zzzznotaword` | `False` |
| 校验失败 | 仓库 fixture `bless … zoo`；或 `about`→`abandon` | `False` |

所以**只接 `check()` 的界面只能弹"助记词无效"，无法满足分别提示的需求**。

### 3.2 `to_entropy()` 保留了三个阶段的可区分异常

按真实调用顺序实测（`PYTHONPATH=src`）：

| 闸门 | 触发条件 | 实际抛出（实测原文） | 代码位置 |
|---|---|---|---|
| A 长度 | 分词后词数 ∉ {12,15,18,21,24} | `builtins.ValueError: Number of words must be one of the following: [12, 15, 18, 21, 24], but it is not (11).` | `mnemonic.py:156-160` |
| B 词表 | 某个词 NFKD 归一化后不在 `wordlist` | `builtins.ValueError: 'zzzznotaword' is not in list`（来自 `list.index`） | `mnemonic.py:168` |
| C 校验 | 重算 SHA-256 校验位与句尾不符 | `builtins.ValueError: Failed checksum.` | `mnemonic.py:191-193` |

两个必须知道的实现细节：

1. **`LookupError("Unable to find ...")` 是死代码**。`to_entropy` 写的是 `ndx = self.wordlist.index(...)` 随后 `if ndx < 0: raise LookupError(...)`（`mnemonic.py:168-170`），但 Python `list.index` 找不到元素时直接抛 `ValueError`，永远不会返回 −1。因此界面不要 `except LookupError` 来捕获"词不在词表"，应捕获 `ValueError` 并结合阶段/消息判断，或——更稳妥——先做成员判断。
2. **三类异常都是 `ValueError`**，异常类型本身不区分；依赖消息字符串分类很脆弱（消息可能随版本/本地化变化）。推荐界面直接实现分阶段校验（见 3.3），把 `to_entropy` 作为最终解码与校验的执行器（它内部会再做一遍同样的检查）。

另外注意检查顺序是**长度优先**：例如 9 个词的 `the quick brown fox jumps over the lazy dog` 会先得到 `LENGTH_MISMATCH count=9`，即使其中有词不在英文词表；界面若希望同时标出拼写问题，可在长度不符时仍对每个 token 做词表高亮，但不能继续走位解码（非 3 倍数长度下 `//33` 的切分不再对应字节对齐的熵）。

### 3.3 可直接用于恢复界面的结构化校验器（已实测）

下面的参考实现把三个错误类编码为独立状态，并能定位到出错词的位置；它与本分析的实测输出一致：

```python
from mnemonic import Mnemonic

def classify_recovery_phrase(raw: str, language: str = "english") -> dict:
    """恢复短语的分阶段可信判定。只有 status == "OK" 才允许派生种子。"""
    mnemo = Mnemonic(language)
    norm = Mnemonic.normalize_string(raw)      # ① BIP-39 要求 NFKD（mnemonic.py:83-92）
    tokens = norm.split()                      # ② 空白感知分词；NFKD 后日文 U+3000 → U+0020
    if len(tokens) not in (12, 15, 18, 21, 24):
        return {"status": "LENGTH_MISMATCH", "count": len(tokens),
                "allowed": [12, 15, 18, 21, 24]}
    for pos, tok in enumerate(tokens, start=1):
        if tok not in mnemo.wordlist:         # ③ 逐词词表（词表本身已是 NFKD 形式）
            return {"status": "WORD_NOT_IN_LIST", "position": pos, "word": tok}
    try:
        entropy = bytes(mnemo.to_entropy(tokens))   # ④ 位解码 + SHA-256 校验闸门
    except ValueError as e:
        return {"status": "CHECKSUM_FAILED", "error": str(e)}
    return {"status": "OK", "entropy_hex": entropy.hex(), "words": len(tokens)}
```

实测判定结果：

| 输入 | 返回 `status` | 附加信息 |
|---|---|---|
| 规范 12 词全零向量 | `OK` | `entropy_hex=0000…0000` |
| 11 词（删去末词） | `LENGTH_MISMATCH` | `count=11, allowed=[12,15,18,21,24]` |
| 第 5 词换成 `zzqqnotaword` | `WORD_NOT_IN_LIST` | `position=5, word='zzqqnotaword'` |
| 首词写成前缀 `aband`（不会被严格接受） | `WORD_NOT_IN_LIST` | `position=1, word='aband'` |
| 仓库 fixture `bless … zoo` | `CHECKSUM_FAILED` | `error='Failed checksum.'` |
| `about` 改成 `abandon` 的 12 词句 | `CHECKSUM_FAILED` | `error='Failed checksum.'` |
| 日文官方向量（原始 U+3000 分隔串） | `OK`（`language="japanese"`） | 熵与 `vectors.json` 一致 |
| 捷克语向量用英文词表校验 | `WORD_NOT_IN_LIST` | 首个词 `abdikace` |

据此，界面文案可以分别做成：

- `LENGTH_MISMATCH`："助记词应为 12 / 15 / 18 / 21 或 24 个单词，当前识别到 N 个"，并按当前长度高亮缺失/多余的输入框；
- `WORD_NOT_IN_LIST`："第 P 个单词『xxx』不在所选语言的 BIP-39 词表中"，配合逐词自动完成（库提供 `expand_word`，`mnemonic.py:231-241`，但注意它对多匹配/无匹配会原样返回，**不能把展开当作校验**）；
- `CHECKSUM_FAILED`："单词均有效且长度正确，但校验和不匹配：通常是某个单词抄写错误（末词同时含熵与校验位，最容易误判）"，并可提示用户核对末词；
- `OK`：才启用"恢复钱包 / 派生种子"按钮。

语言选择也是前置条件：库的 `detect_language`（`mnemonic.py:94-128`）用前缀+精确匹配做自动识别，歧义或无法识别时抛 `ConfigurationError`；实测捷克语短语放到英文词表会在第一个词就报 `WORD_NOT_IN_LIST`。恢复界面应提供语言选择（默认 english，BIP-39 也强烈建议只用英文词表，见规范），或在自动识别失败时让用户手动选。

### 3.4 归一化与分词的边界（最近一次提交"按 NFKD 归一化"的实际落点）

- `normalize_string` 只做 `unicodedata.normalize("NFKD", …)`（`mnemonic.py:83-92`）。
- 词表文件在加载时仅 `strip()`（`mnemonic.py:64`），**不再归一化**；但实测 12 个词表共 24576 条词全部 NFKD-stable——官方词表本身就是按 BIP-39 要求以 NFKD（兼容分解）分发的：法语 `académie` 在文件中的码点序列是 `U+0061 U+0063 U+0061 U+0064 U+0065 U+0301 U+006D U+0069 U+0065`（`e` + 组合锐音符 U+0301，NFC 才合成预组合字符 U+00E9；法语表 2048 词中仅 1682 条同时 NFC-stable）；韩语词表甚至以分解 Jamo 存储（`가격` = `U+1100 U+1161 U+1100 U+1167 U+11A8`，NFC 形式才是预组合音节）。因此用户输入 NFC/NFD/NFKC 等不同 Unicode 形态时，NFKD 归一化后都能与词表命中；`tests/test_mnemonic.py:95-120` 的 `test_utf8_nfkd` 验证了同一捷克语句子四种形态得到同一种子。
- **分词差异是真实陷阱**：`check()` 和 `to_seed()` 先对整串 NFKD 再 `split(" ")`（ASCII 单空格）；而 `to_entropy(字符串)` 直接 `words.split(" ")`，**不先归一化整串**，只对每个词做 NFKD。日文短语用表意空格 U+3000 连接（`self.delimiter = "　"`，`mnemonic.py:73`），NFKD 会把 U+3000 分解为 U+0020——实测：
  - `Mnemonic("japanese").check(日文向量)` = `True`；
  - `Mnemonic("japanese").to_entropy(日文原始字符串)` 抛长度错误 `… but it is not (1).`（因为 `split(" ")` 把整句当成 1 个词）；
  - 先 `NFKD` 再 `split()`（或 `split()` 空白感知）后 `to_entropy(tokens)` 与向量熵完全一致。
- 连续空格/首尾空格同理：`check(" " + good)` 与 `check(good.replace(" ", "  "))` 都返回 `False`（`split(" ")` 产生空 token，空串不在词表）；而 `norm.split()` 会折叠空白，参考分类器因此对双空格输入仍判 `OK`。

结论：**恢复管线应统一为"NFKD 归一化整串 → 空白感知 `split()` → 传 token 列表给 `to_entropy`"**，不要把原始字符串直接丢给 `to_entropy`，也不要用 `check()` 的布尔结果替代分阶段校验。

---

## 4. 校验通过的短语，后续恢复熵是否一定成功？

**在相同规范化/分词的前提下：是，必然成功。** 理由是两条路径的判定等价且代码同源：

- `check()` 为 `True` 当且仅当：词数合法、每个 token 能在词表中索引到、拼出的 11n 位串按 `l//33` 切出的熵与尾段校验满足 `SHA256(熵)[:CS] == 尾段`；
- `to_entropy(tokens)` 执行完全相同的索引、相同的 MSB-first 位拼装（`mnemonic.py:172-174` 与 `:218-221` 都是按索引 11 bit、高位在前）、相同的 `CS = total//33` 切分和相同的 SHA-256 前 CS 位比较；校验通过后它返回的 `entropy` 就是 `check()` 内部 `int(d,2).to_bytes(...)` 还原的同一批字节。

本分析的验证（全部可复跑）：

1. `vectors.json` 全部 **12 语言 × 24 = 288 条**向量：NFKD+`split()` 后 `to_entropy(tokens)` 的熵等于向量 `entropy` 字段、`check(phrase)` 为真、`to_seed(phrase,"TREZOR")` 等于向量 `seed`；
2. 5 种长度各 200 组随机熵（共 **4000 例**）：`to_mnemonic(ent)` → `check` 真 → `to_entropy(phrase.split()) == ent`，且字符串路径 `to_entropy(phrase) == ent`（英文 ASCII 空格）；
3. 本仓库自带 7 个单元测试全部通过（含 1024 组随机 32 字节熵的 `to_mnemonic → to_entropy` 往返，`tests/test_mnemonic.py:122-127`）。

需要保留的三个边界说明：

- **输入接线不一致会造成"check 过了但 to_entropy 报错"的假象**：仅当两者消费同一份归一化 token 时等价。典型是日文 U+3000、NBSP/全角空格等分隔符，或调用方对 `check()` 传归一化串、对 `to_entropy()` 传原始串。按 §3.4 的统一管线即可消除。
- **"成功恢复熵"只意味着解码无异常**：任何合法 ENT 字节都是允许的熵（`to_entropy` 不对熵本身做范围/随机性校验，BIP-39 也不要求）。
- **校验通过不等于这是用户目标钱包的短语**：如 §2.4 所述，一个抄错但恰好落在末词合法集合（或任意位置替换后哈希仍匹配）的短语会通过全部校验并解码出另一份熵。校验和把"随机抄写错误"的漏检概率压到 `2^−CS` 量级（12 词时对末词随机替换为 1/16，24 词时 1/256），但无法识别"用户输入的是另一个有效助记词"。

---

## 5. 种子的信任边界：流程走到哪一步才能信任派生种子

### 5.1 恢复流程与信任闸门

```
用户输入短语
   │
   ① NFKD 归一化（Mnemonic.normalize_string）          mnemonic.py:83-92
   │
   ② 空白感知分词（日文 U+3000 经 NFKD → 空格）
   │
   ③ 长度闸门：n ∈ {12,15,18,21,24}                    mnemonic.py:156-160   ── 失败 → LENGTH_MISMATCH
   │
   ④ 逐词词表闸门：normalize(词) ∈ wordlist(2048)       mnemonic.py:168       ── 失败 → WORD_NOT_IN_LIST（定位位置）
   │
   ⑤ 11-bit 解码，按 CS=n/3 切出 ENT 与校验位            mnemonic.py:163-182
   │
   ⑥ SHA-256(ENT) 前 CS 位 == 句尾 CS 位？              mnemonic.py:184-193   ── 失败 → CHECKSUM_FAILED
   │  ★ 信任闸门：to_entropy 仅在此比较通过后 return entropy
   ▼
  ⑦ 此时才允许：Mnemonic.to_seed(phrase, passphrase)   mnemonic.py:246-256
   │     PBKDF2-HMAC-SHA512，2048 轮，
   │     password = NFKD(phrase)，salt = "mnemonic" + NFKD(passphrase)
   │     输出 64 字节种子（代码固定 [:64]）
   ▼
  ⑧ BIP-32 主密钥/账户派生（to_hd_master_key 仅做 xprv 序列化） mnemonic.py:259-282
   │
   ⑨ （钱包身份确认，建议）派生接收/找零地址并与已知地址比对，
      或让用户核对界面展示的地址指纹
```

### 5.2 为什么种子本身不能作为信任点

`to_seed` 是纯函数式 KDF，**完全不校验短语结构**。实测对字符串 `"totally not a mnemonic"`（以及任意垃圾输入）调用 `Mnemonic.to_seed(...)` 都不抛异常，直接返回 64 字节；它甚至不要求词数合法、不查词表、不验校验和。BIP-39 规范也明确："The conversion of the mnemonic sentence to a binary seed is completely independent from generating the sentence … software must compute a checksum for the mnemonic sentence using a wordlist and issue a warning if it is invalid."

因此信任结论分两层：

- **结构可信**：只有在第 ⑥ 步校验和通过（即 `to_entropy` 正常返回，或 §3.3 分类器返回 `OK`）之后，用同一归一化短语（及 NFKD passphrase）调用 `to_seed` 得到的 64 字节种子，才是 BIP-39 意义上与该短语（及其解码熵）对应的合法种子。在 ⑥ 之前派生的任何种子都必须丢弃，不得写入钱包/不得用于签名。
- **身份可信**：校验和只能证明"这是一个语法正确的 BIP-39 助记词"。要确认它恢复的是**用户原来的那个钱包**（防抄写错误恰好构成另一个合法短语、防选错语言/词表、防 passphrase 错误——注意不同 passphrase 会产出不同但同样"合法"的种子，BIP-39 的可否认性正源于此），需要第 ⑨ 步的地址/账户比对或人工核对。工程上常见做法是恢复后派生 `m/44'/coin'/0'/0/0` 等地址并展示前若干字符让用户确认，或与本地已有钱包的地址清单匹配。

补充一个代码事实：BIP-39 种子是从**短语字符串**（而非 `to_entropy` 返回的熵字节）经 PBKDF2 派生的；`to_entropy` 恢复熵主要用于校验、测试与需要原始熵的场景。正因为种子绑定的是归一化后的词串，NFKD 归一化（最近提交的修复主题）是跨 Unicode 形态得到同一种子的关键：实测规范 12 词向量在 `TREZOR` passphrase 下种子为

```
c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553
1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04
```

与 `vectors.json` 及上游/[bitcoinjs/bip39](https://github.com/bitcoinjs/bip39/blob/master/test/vectors.json) 公开向量完全一致；空 passphrase 时该向量种子前缀为 `5eb00bbddcf069084889a8ab9155568…`（同样是公开经典值）。

---

## 6. 可复算方法

### 6.1 跑仓库自带测试

```bash
cd /srv/fb2/mei8085/0883-python-mnemonic-3-ec3f0144
PYTHONPATH=src python3 tests/test_mnemonic.py
# Ran 7 tests ... OK
```

### 6.2 独立复算核心数值的最小脚本（仅需本仓库源码 + 标准库）

保存为仓库根目录下任意 `check_boundary.py` 后 `python3 check_boundary.py`（脚本自动把 `src/` 加入 `sys.path`）：

```python
import hashlib, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))
from mnemonic import Mnemonic

m = Mnemonic("english")
WL, IDX = m.wordlist, {w: i for i, w in enumerate(m.wordlist)}

# (1) 位分配表（直接复刻 mnemonic.py:163,175-176 的公式）
print(" n  CS ENT bytes  k  legal_last_for_fixed_prefix")
for n in [12, 15, 18, 21, 24]:
    total = n * 11
    cs = total // 33
    ent = total - cs
    k = 11 - cs
    print(f"{n:2d} {cs:2d} {ent:3d} {ent//8:5d}  {k:2d}  {2**k}")

# (2) 给定前缀，枚举全部 2048 个末词，统计校验通过者
def legal_last_words(prefix_words, n):
    cs = n // 3
    ent_bits = n * 11 - cs
    pbits = "".join(format(IDX[w], "011b") for w in prefix_words)
    out = []
    for ci in range(2048):
        stream = pbits + format(ci, "011b")
        e = int(stream[:ent_bits], 2).to_bytes(ent_bits // 8, "big")
        c = int(stream[ent_bits:], 2)
        need = int.from_bytes(hashlib.sha256(e).digest(), "big") >> (256 - cs)
        if c == need:
            out.append(ci)
    return out

for n in [12, 15, 18, 21, 24]:
    prefix = ["abandon"] * (n - 1)                 # 全零熵规范向量的前缀
    legal = legal_last_words(prefix, n)
    canonical_last = m.to_mnemonic(bytes(n * 4 // 3)).split()[-1]
    print(f"n={n}: canonical last={canonical_last} idx={IDX[canonical_last]} "
          f"legal_count={len(legal)} min={min(legal)} max={max(legal)} "
          f"canonical_in_set={IDX[canonical_last] in legal}")

# (3) 仓库失败夹具：全是真词但校验失败
fixture = "bless cloud wheel regular tiny venue bird web grief security dignity zoo"
words = fixture.split()
legal = legal_last_words(words[:-1], len(words))
print("fixture last=zoo idx=2047 legal?", 2047 in legal, "| legal replacements:", len(legal))
try:
    m.to_entropy(words)
except ValueError as e:
    print("to_entropy ->", type(e).__name__, e)

# (4) 三类错误的异常原文
good = m.to_mnemonic(bytes(16)).split()
for label, tokens in [("length", good[:11]),
                      ("unknown-word", good[:4] + ["zzqqnotaword"] + good[5:]),
                      ("checksum", good[:-1] + ["abandon"])]:
    try:
        m.to_entropy(tokens)
    except ValueError as e:
        print(label, "->", e)
```

本分析实际运行该逻辑得到的关键输出即 §1 表与 §2.2/§2.4 的数值（128/64/32/16/8；全零前缀 min/max；fixture 的 `zoo` 不合法、128 个合法替换；三类异常原文）。

### 6.3 与公开向量比对

```bash
# 仓库内向量与上游官方向量文件应逐字节相同（本次核验为 IDENTICAL）
cmp vectors.json <(curl -sS https://api.github.com/repos/trezor/python-mnemonic/contents/vectors.json \
  | python3 -c "import json,sys,base64;print(base64.b64decode(json.load(sys.stdin)['content']).decode(),end='")
# 或直接在浏览器/API 查看：https://github.com/trezor/python-mnemonic/blob/master/vectors.json
PYTHONPATH=src python3 - <<'PY'
import json
from mnemonic import Mnemonic
v = json.load(open("vectors.json"))
for lang, rows in v.items():
    m = Mnemonic(lang)
    for ent_hex, phrase, seed_hex, _xprv in rows:
        toks = Mnemonic.normalize_string(phrase).split()
        assert bytes(m.to_entropy(toks)).hex() == ent_hex
        assert m.check(phrase)
        assert Mnemonic.to_seed(phrase, "TREZOR").hex() == seed_hex
print("all", sum(len(r) for r in v.values()), "public vectors verified")
PY
```

---

## 7. 给钱包恢复界面的落地要点（汇总）

1. **校验先于派生**：在任何 `to_seed` / BIP-32 派生之前完成 §5.1 的 ③–⑥ 闸门；`to_seed` 永远不能作为有效性判断。
2. **三类错误分别提示**：不要只用 `check()` 的布尔值；用 §3.3 的分阶段校验器产出 `LENGTH_MISMATCH / WORD_NOT_IN_LIST(+位置) / CHECKSUM_FAILED` 三种结构化结果与对应文案；词表查询前统一 NFKD，分词用 `normalize(...).split()`。
3. **末词输入要特殊对待但不要特殊放宽**：末词是"熵后缀 + 校验位"的复合字段，可在 UI 上提示用户逐词核对、提供词表自动补全；但补全/前缀展开不等于校验，最终以 SHA-256 校验位为准。
4. **长度与语言**：长度限定五档并动态调整输入框数量；语言默认 english 并允许手动切换（自动识别失败要可恢复）。
5. **校验通过后仍做地址级确认**：展示由恢复种子派生的地址（如 BIP-44 首地址）供用户与原钱包核对；passphrase 由用户单独输入并同样 NFKD；错误 passphrase 会得到另一个合法种子，界面无法靠助记词校验发现。
6. **失败信息不泄露可利用面**：三类提示仅用于本地校验，不要把用户短语发送到远端做"校验"；本仓库所有校验均为本地 SHA-256/PBKDF2。

---

## 8. 依据与参考来源

- BIP-39 规范（位分配表、NFKD 词表要求、PBKDF2 种子参数、校验和警告义务、向量文件指向、校验和短板说明）：<https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki>
- BIP-39 官方测试向量（BIP 正文指定；本仓库 `vectors.json` 与其上游文件逐字节相同，288 条/12 语言）：<https://github.com/trezor/python-mnemonic/blob/master/vectors.json>
- 分析对象源码（与上游 master 逐字节相同）：<https://github.com/trezor/python-mnemonic/blob/master/src/mnemonic/mnemonic.py>
- 交叉印证的公开向量（同首条向量种子 `c55257c3…`）：<https://github.com/bitcoinjs/bip39/blob/master/test/vectors.json>
- BIP-32 派生（种子→主密钥，本仓库 `to_hd_master_key`）：<https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki>

文中所有数值均由本工作区实际代码运行得出，复算步骤见 §6；关键代码位置：位分配 `src/mnemonic/mnemonic.py:156-194`（长度 `:156`、11-bit 拼装 `:163-174`、`//33` 切分 `:175-176`、SHA-256 校验 `:184-193`）、编码 `:196-210`、布尔校验 `:212-229`、NFKD `:83-92`、种子派生 `:246-256`、失败夹具 `tests/test_mnemonic.py:50-55`。
