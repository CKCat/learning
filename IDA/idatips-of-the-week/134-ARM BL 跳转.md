如果您查看过 IDA ARM 模块的处理器特定设置，您可能会对 `Disable BL jumps detection` 选项感到困惑。

![](assets/2023/03/bl_jump1.png)

它是什么，何时使用？

### 背景

在 ARM 指令集的早期，所有指令都是固定宽度的 32 位。

- B (branch) 指令为偏移量分配了 24 位，跳转范围为 ±32MB。

后来，ARM 引入了 Thumb 模式：

- 使用 16 位紧凑编码
- 其中的 B 指令只有 ±2KB 范围，通常足够函数内部跳转
- 如果需要更远的跳转，就必须生成更长的指令序列

一些编译器作者发现：

- `BL` (branch with link) 指令（通常用于函数调用）也可以用作普通跳转
- 在 ARM 上，函数调用不会使用栈，`BL` 的唯一副作用是设置 `LR`（link register）为下一条指令地址
- 如果函数在开头保存了 `LR`，那么中间的 `BL` 覆盖 `LR` 也无妨，因为返回时可以从栈中恢复

`BL` 在 Thumb 模式下被编码为一对 16 位指令，跳转范围 ±4MB，比普通 Thumb B 指令大得多。

后来，Thumb-2 引入了 32 位版本的 `B`，跳转范围 ±16MB，因此在现代处理器上这种“`BL` 代替 `B`”的技巧不再常见，但在旧代码中仍然需要支持。

### 示例

在一个 Thumb 模式程序中：

![](assets/2023/03/bl_jump2.png)

- IDA 因为遇到 `BL` 指令而创建了一个函数（默认认为是函数调用）
- 但实际上 `sub_C` 是前一个函数的延续，`BL` 只是被用作跳转
- 由于函数在开头保存了 `LR`，`BL` 覆盖 `LR` 并不会影响返回

### 手动处理单条指令

如果这种 `BL-as-branch` 用法只出现在少数地方，可以手动处理：

- 将光标放在 `BL` 指令上
- 菜单：`Edit > Other > Force BL jump`

![](assets/2023/03/bl_jump3.png)

IDA 会在该 BL 指令后添加一条虚线注释，表示它不会继续到下一条指令。 然后你可以删除错误创建的函数，并扩展或重建原始函数。

### 修改分析行为

如果二进制中有大量这种情况，可以让分析器在创建函数前检查每个 `BL` 的目标：

- 在处理器特定选项中关闭 `Disable BL jumps detection`
- 重新分析程序

注意：

- 可能需要删除之前错误创建的函数
- 更好的做法是重新加载文件，并在初始 `Load File dialog` 中修改选项
- 如果希望默认启用，可以在 `ida.cfg` 中修改 `ARM_DISABLE_BL_JUMPS`

### 强制覆盖分析结果

如果自动检测失败（把 `BL` 当成 `jump` 而不是 `call`，或反之），可以手动覆盖：

- `Force BL jump`
- `Force BL call`

此外，如果你发现了特定的代码模式并需要脚本化处理，可以使用 IDC 函数：

- `force_bl_jump(ea)`
- `force_bl_call(ea)`

原文地址：https://hex-rays.com/blog/igors-tip-of-the-week-134-arm-bl-jumps
