# BePack V2 工程模板

此分支提供 BePack V2 Windows 客户端标准包的最小 Git 工程。V1 工具和发布工作流仍保留在 main。

整合包工坊每次创建时在线克隆此分支。根清单中的 ID、作者、游戏版本、包版本与许可是供结构验证的示例，不能作为作者自己填写或确认的内容。新建草稿只填名称，实际字段在工坊内补齐。

制作时把随包成品放入 payload/，核对许可及第三方署名；外链资源在清单中声明 HTTPS ZIP 及 SHA-256。使用整合包工坊执行检查、本地导出或 GitHub 发布。

## 发布

在作者仓库启用 GitHub Actions 和不可变发行，设置仓库变量 `BEPACK_TOOL_COMMIT` 为官方工坊中提供 V2 CI 命令的完整提交 SHA。在作者仓库的 Actions Secrets 中设置 `BEPACK_TOOL_READ_TOKEN`，使用仅能读取 `copper-lamp/cgl-pack-workshop` 仓库 Contents 的细粒度令牌。工程检查由同仓分支推送或手动触发。确认具有扫描上传授权后，设置仓库变量 `VT_UPLOAD_CONSENT=true`，并将获准的 VirusTotal 凭据放在仓库 Secret `VT_API_KEY`。

从工坊推送 `v<version>-windows` 标签。工作流校验标签、构建项目、取得扫描收据，再发布单个 `.bepack`。元数据仓库独立核验包和扫描证据后处理收录。

将作者资源保存在 `payload/` 和 `overrides/`。模板已排除本地缓存、环境变量文件、构建产物和扫描报告。已被 Git 跟踪的文件仍会保留在仓库历史中。
