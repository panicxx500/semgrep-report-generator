# semgrep-report-generator

将 Semgrep JSON 扫描结果转换为可视化 HTML 报告或 CSV 导出文件。

## 功能特性

- **HTML 可视化报告** - 交互式界面，支持搜索和筛选
- **CSV 导出** - 便于导入 Excel 或项目管理工具
- **统计分析** - Top 10 问题文件、Top 10 问题规则
- **自定义标题** - 支持自定义报告标题
- **动态筛选** - 按严重程度、漏洞类别实时筛选

## 安装

```bash
# 无需额外依赖，Python 3.7+ 内置支持
python3 --version  # 确保 Python 3.7+
```

## 使用方法

### 基本用法

```bash
# 生成 HTML 报告（默认）
python3 semgrep-report-generator.py semgrep.json

# 指定输出文件
python3 semgrep-report-generator.py semgrep.json -o report.html

# 导出 CSV
python3 semgrep-report-generator.py semgrep.json -o report.csv

# 使用 format 参数
python3 semgrep-report-generator.py semgrep.json --format csv
```

### 高级选项

```bash
# 自定义报告标题（仅 HTML 有效）
python3 semgrep-report-generator.py semgrep.json -t "项目安全扫描报告" -o report.html
```

## 命令行参数

| 参数 | 说明 |
|------|------|
| `input` | 输入的 Semgrep JSON 文件路径 |
| `-i, --input` | 输入文件路径（另一种写法） |
| `-o, --output` | 输出文件路径 |
| `-f, --format` | 输出格式：`html` 或 `csv`（默认 html） |
| `-t, --title` | 自定义报告标题（仅 HTML 有效） |
| `--version` | 显示版本号 |

## HTML 报告功能

### 概览统计
- 总发现问题数量
- 警告/错误分类统计
- 扫描文件数量

### 统计分析
- Top 10 问题文件（按漏洞数量排序）
- Top 10 问题规则（按出现频率排序）
- 可视化条形图展示

### 筛选功能
- 全文搜索（支持文件路径、规则 ID）
- 按严重程度筛选（警告/错误）
- 按漏洞类别筛选（动态生成）

### 打印支持
- 支持浏览器打印为 PDF
- 打印时自动隐藏筛选栏

## CSV 字段说明

| 字段 | 说明 |
|------|------|
| 规则ID | Semgrep 规则标识符 |
| 漏洞类型 | 漏洞分类（如不安全的反序列化） |
| 文件路径 | 问题所在文件 |
| 行号 | 代码行号 |
| 严重程度 | WARNING 或 ERROR |
| 描述 | 问题详细说明 |
| CWE | CWE 编号 |
| OWASP | OWASP 分类 |
| 修复建议 | 修复代码建议 |
| 置信度 | HIGH / MEDIUM / LOW |
| 影响 | 影响程度 |

## 示例

```bash
# 扫描单个项目
python3 semgrep-report-generator.py scan_results.json -o report.html

# 导出 CSV 用于 Excel 分析
python3 semgrep-report-generator.py scan_results.json -o vulnerabilities.csv --format csv

# 自定义标题
python3 semgrep-report-generator.py scan_results.json -t "Web 应用安全扫描报告" -o report.html
```

## 依赖

- Python 3.7+
- 无需额外依赖（标准库）

## 许可证

MIT License
