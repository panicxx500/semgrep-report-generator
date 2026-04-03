#!/usr/bin/env python3
"""
Semgrep JSON 报告转换为 HTML 可视化报告

Usage:
    python semgrep-report-generator.py input.json              # 生成 HTML
    python semgrep-report-generator.py input.json -o output.html  # 指定输出文件
"""

import argparse
import json
import sys
from pathlib import Path


def get_category(check_id: str) -> str:
    """根据 check_id 判断问题类别"""
    if 'deserialization' in check_id:
        return 'deserialization'
    elif 'crypto' in check_id or 'ssl' in check_id or 'random' in check_id:
        return 'crypto'
    elif 'md5' in check_id or 'hash' in check_id:
        return 'hash'
    return 'other'


def escape_html(text) -> str:
    """转义 HTML 特殊字符"""
    if not text:
        return ''
    # 处理列表类型
    if isinstance(text, list):
        text = ', '.join(str(x) for x in text)
    text = str(text)
    return (text
            .replace('&', '&amp;')
            .replace('<', '&lt;')
            .replace('>', '&gt;')
            .replace('"', '&quot;')
            .replace("'", '&#39;'))


def clean_vulnerability_class(vuln_class) -> str:
    """清理漏洞类型，去除列表格式和多余字符"""
    if not vuln_class:
        return 'Security Issue'

    # 如果是列表，取第一个非空元素
    if isinstance(vuln_class, list):
        for item in vuln_class:
            if item:
                vuln_class = item
                break
        else:
            return 'Security Issue'

    # 转换为字符串并清理
    vuln_class = str(vuln_class).strip()
    # 去除首尾的方括号和引号
    vuln_class = vuln_class.strip("[]'\"")

    return vuln_class if vuln_class else 'Security Issue'


def format_results(results: list) -> list:
    """格式化结果数据"""
    formatted = []
    for result in results:
        check_id = result.get('check_id', '')
        short_check_id = '.'.join(check_id.split('.')[-2:]) if check_id else ''

        metadata = result.get('extra', {}).get('metadata', {})
        cwe_list = metadata.get('cwe', [])
        owasp_list = metadata.get('owasp', [])
        fix = metadata.get('fix') or result.get('extra', {}).get('fix', '')

        formatted.append({
            'check_id': check_id,
            'short_check_id': short_check_id,
            'path': result.get('path', ''),
            'line': result.get('start', {}).get('line', 0),
            'message': result.get('extra', {}).get('message', ''),
            'lines': result.get('extra', {}).get('lines', ''),
            'vulnerability_class': clean_vulnerability_class(metadata.get('vulnerability_class')),
            'cwe_list': cwe_list,
            'owasp_list': owasp_list,
            'fix': fix,
            'confidence': metadata.get('confidence', 'N/A'),
            'impact': metadata.get('impact', 'N/A'),
            'category': get_category(check_id),
            'severity': result.get('extra', {}).get('severity', 'WARNING'),
        })
    return formatted


def generate_html(data: dict, title: str = None) -> str:
    """生成 HTML 报告"""
    results = data.get('results', [])
    scanned_files = data.get('paths', {}).get('scanned', [])

    formatted_results = format_results(results)

    warning_count = sum(1 for r in results if r.get('extra', {}).get('severity') == 'WARNING')
    error_count = sum(1 for r in results if r.get('extra', {}).get('severity') == 'ERROR')
    info_count = sum(1 for r in results if r.get('extra', {}).get('severity') == 'INFO')

    # ============ 动态类别 ============
    # 收集所有唯一类别
    categories = set()
    for r in formatted_results:
        if r['category'] and r['category'] != 'other':
            categories.add(r['category'])
    # 类别名称映射
    category_names = {
        'deserialization': '不安全的反序列化',
        'crypto': '加密问题',
        'hash': '弱哈希算法',
    }

    # ============ 统计分析 ============
    # 按文件统计
    file_stats = {}
    for r in formatted_results:
        path = r['path']
        if path not in file_stats:
            file_stats[path] = {'total': 0, 'error': 0, 'warning': 0}
        file_stats[path]['total'] += 1
        if r['severity'] == 'ERROR':
            file_stats[path]['error'] += 1
        elif r['severity'] == 'WARNING':
            file_stats[path]['warning'] += 1
        elif r['severity'] == 'INFO':
            if 'info' not in file_stats[path]:
                file_stats[path]['info'] = 0
            file_stats[path]['info'] += 1

    # 按规则统计
    rule_stats = {}
    for r in formatted_results:
        rule = r['short_check_id']
        vuln_type = r['vulnerability_class']
        key = f"{rule}:{vuln_type}"
        if key not in rule_stats:
            rule_stats[key] = {'count': 0, 'severity': r['severity'], 'vuln_class': vuln_type, 'rule': rule}
        rule_stats[key]['count'] += 1

    # Top 问题文件（按总数排序）
    top_files = sorted(file_stats.items(), key=lambda x: x[1]['total'], reverse=True)[:10]
    # Top 问题规则
    top_rules = sorted(rule_stats.items(), key=lambda x: x[1]['count'], reverse=True)[:10]

    # 默认标题
    report_title = title or "Semgrep 安全扫描报告"

    html = f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{escape_html(report_title)}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f7fa; color: #333; line-height: 1.6; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        header {{ background: linear-gradient(135deg, #667eea, #764ba2); color: white; padding: 30px; border-radius: 12px; margin-bottom: 30px; box-shadow: 0 4px 20px rgba(102, 126, 234, 0.3); }}
        header h1 {{ font-size: 28px; margin-bottom: 10px; }}
        header .subtitle {{ opacity: 0.9; font-size: 14px; }}

        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 20px; margin-bottom: 30px; }}
        .summary-card {{ background: white; padding: 20px; border-radius: 10px; text-align: center; box-shadow: 0 2px 10px rgba(0,0,0,0.05); }}
        .summary-card .number {{ font-size: 36px; font-weight: bold; }}
        .summary-card .label {{ color: #666; font-size: 14px; margin-top: 5px; }}
        .summary-card.warning .number {{ color: #e6a23c; }}
        .summary-card.error .number {{ color: #f56c6c; }}
        .summary-card.info .number {{ color: #909399; }}

        .filter-bar {{ background: white; padding: 15px 20px; border-radius: 10px; margin-bottom: 20px; box-shadow: 0 2px 10px rgba(0,0,0,0.05); display: flex; gap: 15px; flex-wrap: wrap; }}
        .filter-bar input {{ padding: 8px 15px; border: 1px solid #ddd; border-radius: 6px; font-size: 14px; flex: 1; min-width: 200px; }}
        .filter-bar select {{ padding: 8px 15px; border: 1px solid #ddd; border-radius: 6px; font-size: 14px; cursor: pointer; }}


        .results {{ display: flex; flex-direction: column; gap: 15px; }}
        .result-card {{ background: white; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.05); overflow: hidden; }}
        .result-card:hover {{ box-shadow: 0 4px 20px rgba(0,0,0,0.1); }}
        .result-header {{ padding: 20px; background: #fafafa; border-bottom: 1px solid #eee; }}
        .result-title {{ display: flex; align-items: center; gap: 12px; }}
        .severity-badge {{ padding: 4px 12px; border-radius: 20px; font-size: 12px; font-weight: 600; text-transform: uppercase; }}
        .severity-badge.warning {{ background: #fdf6ec; color: #e6a23c; }}
        .severity-badge.error {{ background: #fef0f0; color: #f56c6c; }}
        .severity-badge.info {{ background: #f4f4f5; color: #909399; }}
        .result-title h3 {{ font-size: 16px; }}
        .result-title .path {{ font-size: 13px; color: #666; margin-top: 4px; }}
        .result-title .path .line {{ color: #409eff; font-weight: 500; }}

        .result-body {{ padding: 20px; }}
        .section {{ margin-bottom: 15px; }}
        .section-title {{ font-size: 13px; font-weight: 600; color: #666; margin-bottom: 8px; text-transform: uppercase; letter-spacing: 0.5px; }}
        .message {{ background: #f8f9fa; padding: 12px; border-radius: 6px; font-size: 14px; border-left: 3px solid #409eff; }}
        .code-block {{ background: #282c34; color: #abb2bf; padding: 15px; border-radius: 6px; font-family: Monaco, Menlo, monospace; font-size: 13px; overflow-x: auto; white-space: pre; line-height: 1.5; }}
        .tags {{ display: flex; flex-wrap: wrap; gap: 8px; }}
        .tag {{ padding: 4px 10px; background: #ecf5ff; color: #409eff; border-radius: 4px; font-size: 12px; }}
        .tag.cwe {{ background: #fef0f0; color: #f56c6c; }}
        .tag.owasp {{ background: #fdf6ec; color: #e6a23c; }}
        .tag.fix {{ background: #f0f9ff; color: #909399; }}

        .empty-state {{ text-align: center; padding: 60px 20px; color: #999; }}
        footer {{ text-align: center; padding: 30px; color: #999; font-size: 13px; }}

        /* 统计分析样式 */
        .stats-section {{ margin-bottom: 30px; }}
        .stats-section h2 {{ font-size: 18px; margin-bottom: 15px; color: #333; }}
        .stats-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }}
        .stats-card {{ background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.05); }}
        .stats-card h3 {{ font-size: 14px; color: #666; margin-bottom: 15px; }}
        .stats-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
        .stats-table th {{ text-align: left; padding: 8px; border-bottom: 2px solid #eee; color: #666; font-weight: 600; }}
        .stats-table td {{ padding: 8px; border-bottom: 1px solid #eee; }}
        .stats-table tr:hover {{ background: #fafafa; }}
        .stats-table .count {{ font-weight: bold; color: #409eff; }}
        .stats-table .count.error {{ color: #f56c6c; }}
        .stats-table .count.warning {{ color: #e6a23c; }}
        .bar-container {{ display: flex; align-items: center; gap: 10px; }}
        .bar-bg {{ flex: 1; height: 8px; background: #eee; border-radius: 4px; overflow: hidden; }}
        .bar-fill {{ height: 100%; background: #409eff; border-radius: 4px; }}
        .bar-fill.error {{ background: #f56c6c; }}
        .bar-fill.warning {{ background: #e6a23c; }}
        .file-path {{ max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}

        @media print {{
            body {{ background: white; }}
            .result-card {{ box-shadow: none; border: 1px solid #ddd; margin-bottom: 10px; }}
            .filter-bar {{ display: none; }}
            .stats-section {{ page-break-inside: avoid; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>{escape_html(report_title)}</h1>
            <div class="subtitle">Security Analysis Report</div>
        </header>

        <div class="summary">
            <div class="summary-card">
                <div class="number" id="totalCount">{len(results)}</div>
                <div class="label">总发现问题</div>
            </div>
            <div class="summary-card error">
                <div class="number">{error_count}</div>
                <div class="label">错误</div>
            </div>
            <div class="summary-card warning">
                <div class="number">{warning_count}</div>
                <div class="label">警告</div>
            </div>
            <div class="summary-card info">
                <div class="number">{info_count}</div>
                <div class="label">信息</div>
            </div>
            <div class="summary-card">
                <div class="number" id="fileCount">{len(scanned_files)}</div>
                <div class="label">扫描文件数</div>
            </div>
        </div>

        <!-- 统计分析 -->
        <div class="stats-section">
            <h2>统计分析</h2>
            <div class="stats-grid">
                <!-- Top 问题文件 -->
                <div class="stats-card">
                    <h3>Top 10 问题文件</h3>
                    <table class="stats-table">
                        <thead>
                            <tr>
                                <th>文件</th>
                                <th>总计</th>
                                <th>分布</th>
                            </tr>
                        </thead>
                        <tbody>
'''

    max_file_count = top_files[0][1]['total'] if top_files else 1
    for path, stats in top_files:
        short_path = path.split('/')[-1] if '/' in path else path
        bar_width = int(stats['total'] / max_file_count * 100)
        html += f'''                            <tr>
                                <td class="file-path" title="{escape_html(path)}">{escape_html(short_path)}</td>
                                <td class="count">{stats['total']}</td>
                                <td>
                                    <div class="bar-container">
                                        <div class="bar-bg">
                                            <div class="bar-fill" style="width: {bar_width}%"></div>
                                        </div>
                                    </div>
                                </td>
                            </tr>
'''

    html += '''                        </tbody>
                    </table>
                </div>

                <!-- Top 问题规则 -->
                <div class="stats-card">
                    <h3>Top 10 问题规则</h3>
                    <table class="stats-table">
                        <thead>
                            <tr>
                                <th>规则</th>
                                <th>数量</th>
                                <th>分布</th>
                            </tr>
                        </thead>
                        <tbody>
'''

    max_rule_count = top_rules[0][1]['count'] if top_rules else 1
    for key, stats in top_rules:
        bar_width = int(stats['count'] / max_rule_count * 100)
        severity_class = 'error' if stats['severity'] == 'ERROR' else 'warning'
        html += f'''                            <tr>
                                <td title="{escape_html(stats['vuln_class'])}">{escape_html(stats['rule'])}</td>
                                <td class="count {severity_class}">{stats['count']}</td>
                                <td>
                                    <div class="bar-container">
                                        <div class="bar-bg">
                                            <div class="bar-fill {severity_class}" style="width: {bar_width}%"></div>
                                        </div>
                                    </div>
                                </td>
                            </tr>
'''

    html += '''                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <div class="filter-bar">
            <input type="text" id="searchInput" placeholder="搜索文件路径或规则 ID..." oninput="filterResults()">
            <select id="severityFilter" onchange="filterResults()">
                <option value="all">全部严重程度</option>
                <option value="ERROR">错误</option>
                <option value="WARNING">警告</option>
                <option value="INFO">信息</option>
            </select>
            <select id="categoryFilter" onchange="filterResults()">
                <option value="all">全部类别</option>
'''

    # 动态生成类别选项
    for cat in sorted(categories):
        cat_name = category_names.get(cat, cat)
        html += f'                <option value="{cat}">{cat_name}</option>\n'

    html += '''            </select>
        </div>

        <div class="results" id="resultsContainer">
'''

    for r in formatted_results:
        html += f'''            <div class="result-card" data-severity="{r['severity']}" data-category="{r['category']}" data-path="{r['path'].lower()}" data-checkid="{r['check_id'].lower()}">
                <div class="result-header">
                    <div class="result-title">
                        <span class="severity-badge {r['severity'].lower()}">{r['severity']}</span>
                        <div>
                            <h3>{escape_html(r['vulnerability_class'])}</h3>
                            <div class="path">
                                <span>{r['path']}</span>
                                <span class="line">:{r['line']}</span>
                            </div>
                        </div>
                    </div>
                </div>
                <div class="result-body">
                    <div class="section">
                        <div class="section-title">问题描述</div>
                        <div class="message">{escape_html(r['message'])}</div>
                    </div>
                    <div class="section">
                        <div class="section-title">问题代码</div>
                        <div class="code-block">{escape_html(r['lines'])}</div>
                    </div>
                    <div class="section">
                        <div class="section-title">安全标签</div>
                        <div class="tags">
'''
        for cwe in r['cwe_list']:
            html += f'                            <span class="tag cwe">{escape_html(cwe)}</span>\n'
        for owasp in r['owasp_list']:
            html += f'                            <span class="tag owasp">{escape_html(owasp)}</span>\n'
        if r['fix']:
            html += f'                            <span class="tag fix">建议修复: {escape_html(r["fix"])}</span>\n'
        html += f'''                        </div>
                    </div>
                    <div class="section">
                        <div class="section-title">详细信息</div>
                        <div class="tags">
                            <span class="tag">规则: {r['short_check_id']}</span>
                            <span class="tag">置信度: {r['confidence']}</span>
                            <span class="tag">影响: {r['impact']}</span>
                        </div>
                    </div>
                </div>
            </div>
'''

    html += '''        </div>

        <footer>
            Generated by semgrep-report-generator
        </footer>
    </div>

    <script>
        function filterResults() {
            const searchText = document.getElementById('searchInput').value.toLowerCase();
            const severity = document.getElementById('severityFilter').value;
            const category = document.getElementById('categoryFilter').value;
            const cards = document.querySelectorAll('.result-card');

            cards.forEach(card => {
                const cardSeverity = card.dataset.severity;
                const cardCategory = card.dataset.category;
                const cardPath = card.dataset.path;
                const cardCheckId = card.dataset.checkid;

                const matchesSearch = !searchText || cardPath.includes(searchText) || cardCheckId.includes(searchText);
                const matchesSeverity = severity === 'all' || cardSeverity === severity;
                const matchesCategory = category === 'all' || cardCategory === category;

                card.style.display = (matchesSearch && matchesSeverity && matchesCategory) ? 'block' : 'none';
            });

            const visibleCards = Array.from(cards).filter(c => c.style.display !== 'none');
            document.getElementById('totalCount').textContent = visibleCards.length;
        }
    </script>
</body>
</html>'''

    return html


def generate_csv(data: dict) -> str:
    """生成 CSV 报告"""
    results = data.get('results', [])
    formatted_results = format_results(results)

    # CSV 头部
    csv_lines = ['规则ID,漏洞类型,文件路径,行号,严重程度,描述,CWE,OWASP,修复建议,置信度,影响']

    for r in formatted_results:
        row = [
            escape_csv(r['check_id']),
            escape_csv(r['vulnerability_class']),
            escape_csv(r['path']),
            str(r['line']),
            r['severity'],
            escape_csv(r['message']),
            escape_csv(', '.join(r['cwe_list'])),
            escape_csv(', '.join(r['owasp_list'])),
            escape_csv(r['fix'] or ''),
            r['confidence'],
            r['impact'],
        ]
        csv_lines.append(','.join(row))

    return '\n'.join(csv_lines)


def escape_csv(text: str) -> str:
    """转义 CSV 特殊字符"""
    if not text:
        return ''
    text = str(text)
    # 如果包含逗号、引号或换行符，需要用引号包裹并转义内部引号
    if ',' in text or '"' in text or '\n' in text:
        text = '"' + text.replace('"', '""') + '"'
    return text


def main():
    parser = argparse.ArgumentParser(
        description='将 Semgrep JSON 报告转换为可视化报告',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
示例:
    python semgrep-report-generator.py semgrep.json                    # 生成 HTML
    python semgrep-report-generator.py semgrep.json -o report.html     # 指定输出 HTML
    python semgrep-report-generator.py semgrep.json -o report.csv      # 导出 CSV
    python semgrep-report-generator.py semgrep.json --format csv       # 导出 CSV
'''
    )
    parser.add_argument('input', nargs='?', help='输入的 Semgrep JSON 文件路径')
    parser.add_argument('-i', '--input', dest='input_file', help='输入的 Semgrep JSON 文件路径')
    parser.add_argument('-o', '--output', dest='output_file', help='输出的文件路径')
    parser.add_argument('-f', '--format', dest='format', choices=['html', 'csv'], default='html',
                        help='输出格式: html, csv (默认: html)')
    parser.add_argument('-t', '--title', dest='title', help='自定义报告标题（仅 HTML 有效）')
    parser.add_argument('--version', action='version', version='%(prog)s 1.0.0')

    args = parser.parse_args()

    # 确定输入文件
    input_file = args.input or args.input_file
    if not input_file:
        parser.print_help()
        sys.exit(1)

    # 读取 JSON 文件
    input_path = Path(input_file)
    if not input_path.exists():
        print(f'错误: 文件不存在: {input_file}', file=sys.stderr)
        sys.exit(1)

    try:
        with open(input_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        print(f'错误: JSON 解析失败: {e}', file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f'错误: 读取文件失败: {e}', file=sys.stderr)
        sys.exit(1)

    output_format = args.format

    # 如果指定了输出文件，根据后缀名确定格式
    if args.output_file:
        output_path = Path(args.output_file)
        ext = output_path.suffix.lower()
        if ext == '.csv':
            output_format = 'csv'
        elif ext == '.html':
            output_format = 'html'

    # 生成内容
    if output_format == 'csv':
        content = generate_csv(data)
        output_file = args.output_file or str(Path(input_file).with_suffix('.csv'))
    else:
        content = generate_html(data, title=args.title)
        output_file = args.output_file or str(Path(input_file).with_suffix('.html'))

    # 写入文件
    try:
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(content)
        if output_format == 'csv':
            print(f'CSV 报告已生成: {output_file}')
        else:
            print(f'HTML 报告已生成: {output_file}')
    except Exception as e:
        print(f'错误: 写入文件失败: {e}', file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
