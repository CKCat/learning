我们之前介绍过如何从 IDA 导出 disassembly，但那主要是为了与其他工具交互，简单的文本格式就足够了。 然而，如果你想保留 IDA View 的格式和配色（例如用于网页或博客文章），截图是一种方法，但它有缺点：

- 截图无法被搜索引擎索引
- 文件体积较大，不便于后期处理

幸运的是，IDA 提供了另一种更合适的方式：`HTML export`。

### 导出反汇编为 HTML

操作步骤：

- 在反汇编列表中选择需要的地址范围
- 菜单：`File > Produce file > Create HTML file…`
- 输入文件名，IDA 会将带有格式的文本写入文件

![](assets/2023/06/html1.png)

```
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">
<html>
<head>
<meta http-equiv="Content-Type" content="text/html; charset=ISO-8859-1">
<title>IDA - riscv_lscolors64.elf </title>
</head>
<body class="c41">
<span style="white-space: pre; font-family: Consolas,monospace;" class="c1 c41">
<span class="c44">.text:0000000000005528 </span><span class="c5">addi </span><span class="c33">s4</span><span class="c9">, </span><span class="c33">sp</span><span class="c9">, </span><span class="c12">248h</span><span class="c9">+</span><span class="c25">var_1A0
</span><span class="c44">.text:000000000000552C </span><span class="c5">mv </span><span class="c33">a0</span><span class="c9">, </span><span class="c33">s4
</span><span class="c44">.text:000000000000552E </span><span class="c5">mv </span><span class="c33">a1</span><span class="c9">, </span><span class="c33">s0
</span><span class="c44">.text:0000000000005530 </span><span class="c5">li </span><span class="c33">a2</span><span class="c9">, </span><span class="c12">0A0h
</span><span class="c44">.text:0000000000005534 </span><span class="c5">call </span><span class="c37">memcpy
</span>
</span><style type="text/css">
/* line-fg-default */
.c1 { color: blue; }
/* line-bg-default */
.c41 { background-color: white; }
/* line-pfx-func */
.c44 { color: black; }
/* line-fg-insn */
.c5 { color: navy; }
/* line-fg-register-name */
.c33 { color: navy; }
/* line-fg-punctuation */
.c9 { color: navy; }
/* line-fg-numlit-in-insn */
.c12 { color: green; }
/* line-fg-locvar */
.c25 { color: green; }
/* line-fg-code-name */
.c37 { color: blue; }
</style></body></html>
```

生成的 HTML 文件包含：

- 使用 CSS classes 来表示颜色标签
- 打开浏览器后，显示效果与 IDA View 非常接近
- 这种方式比截图更灵活，因为你可以调整 CSS 来修改配色。

![](assets/2023/06/html2.png)

### Pseudocode 导出为 HTML

不仅仅是反汇编，pseudocode 也可以导出为 HTML：

在 `Pseudocode view` 中，右键菜单选择 `Generate HTML…`

![](assets/2023/06/html3.png)
这样可以方便地在网页或文档中嵌入伪代码片段。

相关内容：

[IDA Help: Create HTML File](https://www.hex-rays.com/products/ida/support/idadoc/1504.shtml)

[Hex-Rays interactive operation: Generate HTML file](https://www.hex-rays.com/products/decompiler/manual/cmd_html.shtml)

[Hack of the day #0: Somewhat-automating pseudocode HTML generation, with IDAPython.](https://hex-rays.com/blog/hack-of-the-day-0-somewhat-automating-pseudocode-html-generation-with-idapython/)

原文地址：https://hex-rays.com/blog/igors-tip-of-the-week-145-html-export
