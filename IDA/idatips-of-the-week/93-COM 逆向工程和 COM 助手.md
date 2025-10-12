COM (Component Object Model) 是微软（以及其他厂商）用于创建和使用可复用软件组件的技术，它与具体语言或厂商无关。 它使用一个稳定且定义良好的 ABI，大体兼容 Microsoft C++ ABI，因此在 C++ 中实现和使用 COM 组件非常方便。

### COM 基础

COM 组件及其接口由 `UUID/GUID`（128 位唯一 ID）标识，通常表示为一串十六进制数字组。

例如：`{00000000-0000-0000-C000-000000000046}` 表示 `IUnknown` —— 所有 COM 组件必须实现的基础接口。

每个 COM 接口提供一组函数，类似于 C++ 类。 在二进制层面，它表现为一个包含函数指针的结构，通常命名为 `<name>Vtbl`。

示例：`IUnknown` 的定义：

```c
struct IUnknownVtbl
{
  HRESULT (__stdcall *QueryInterface)(IUnknown *This, const IID *const riid, void **ppvObject);
  ULONG (__stdcall *AddRef)(IUnknown *This);
  ULONG (__stdcall *Release)(IUnknown *This);
};
struct IUnknown
{
  struct IUnknownVtbl *lpVtbl;
};
```

IDA 的标准 `type libraries` 包含大多数 Windows SDK 定义的 COM 接口，因此可以直接导入这些结构。

操作步骤：

- 打开 `Structures window` (`Shift–F9`)
- 右键选择 `Add struct type…` 或按 `Ins`
- 输入接口或其 `vtable` 名称（如 `IUnknownVtbl`），点击 `OK`
- 如果接口已知，会自动从 `type library` 导入

一旦导入，该结构体就可用于标记使用接口指针执行的间接调用。

如何识别代码中使用的接口，常见方法是查看 [CoCreateInstance](https://docs.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-cocreateinstance) API 调用。它返回由 `IID`（接口 ID，一种 GUID）定义的接口指针，你可以检查使用的 `IID`，然后在 Windows SDK 头文件中查找对应接口名。示例：

```
.text:30961A4D push    eax                             ; ppv
.text:30961A4E push    offset riid                     ; riid
.text:30961A53 push    1                               ; dwClsContext
.text:30961A55 push    esi                             ; pUnkOuter
.text:30961A56 push    offset rclsid                   ; rclsid
.text:30961A5B mov     [ebp+ppv], esi
.text:30961A5E call    ds:CoCreateInstance
```

跟踪 `riid`，IDA 会将其格式化为 `IID` 结构：

```
.text:30961C18 riid dd 0EC5EC8A9h                           ; Data1
.text:30961C18                                         ; DATA XREF: sub_30961A2E+20↑o
.text:30961C18                                         ; sub_30DECD76+1D↓o
.text:30961C18 dw 0C395h                               ; Data2
.text:30961C18 dw 4314h                                ; Data3
.text:30961C18 db 9Ch, 77h, 54h, 0D7h, 0A9h, 35h, 0FFh, 70h; Data4
```

对应 GUID：`EC5EC8A9-C395-4314-9C77-54D7A935FF70` 在 `wincodec.h` 中可以找到匹配：

```c
    MIDL_INTERFACE("ec5ec8a9-c395-4314-9c77-54d7a935ff70")
    IWICImagingFactory : public IUnknown
    {
    public:
        virtual HRESULT STDMETHODCALLTYPE CreateDecoderFromFilename(
            /* [in] */ __RPC__in LPCWSTR wzFilename,
            /* [unique][in] */ __RPC__in_opt const GUID *pguidVendor,
            /* [in] */ DWORD dwDesiredAccess,
            /* [in] */ WICDecodeOptions metadataOptions,
            /* [retval][out] */ __RPC__deref_out_opt IWICBitmapDecoder **ppIDecoder) = 0;
    [....]
```

这样我们就知道这是 `IWICImagingFactory`，可以导入其 `IWICImagingFactoryVtbl` 并用来标注后续的调用。

![](assets/2022/06/com_before.png)

IDA 使用结构体函数指针的类型信息来标记和传播参数信息：

![](assets/2022/06/com_after.png)

虽然手动方法可行，但繁琐且容易出错。

### COM Helper 插件

IDA 自带一个 `COM Helper` 插件，可以自动化部分流程。

启用方式：

- 菜单：`Edit > Plugins > COM Helper`

- 默认在新数据库中是启用的

![](assets/2022/06/comhelper_info.png)

使用方法：

- 删除 `riid` 处的 `IID` 实例
- 重新定义为 `GUID`（`Alt–Q`，选择 `“GUID”`）
- 如果该 `GUID` 已知，IDA 会自动将其实例重命名为 `CLSID_<name>`，并导入对应的 `<name>Vtbl`

这样就能直接解析接口指针的间接调用。

### 扩展已知接口列表

- 在 Windows 上，`COM Helper` 会通过注册表 (`HKLM\\Software\\Classes\\Interface`) 检测已知 `GUID`

- 如果未找到，则会查阅 IDA 安装目录下的 `cfg/clsid.cfg` 文件

- 这是一个简单的文本文件，列出 `GUID` 与对应名称

- 你可以将不常见的接口 `GUID` 添加进去，以便在 IDA 中自动识别

原文地址：https://hex-rays.com/blog/igors-tip-of-the-week-93-com-reverse-engineering-and-com-helper
