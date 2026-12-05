import React, { useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FileUp,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { EngineVerdict, PipelineConfig, ScanReportData } from '../types';
import {
  buildPlayerAnnouncement,
  buildPreviewReport,
  buildStandaloneHtmlCertificate,
  formatBytes,
  parseImportedReportJson,
} from '../utils/reportHelpers';

interface ReportViewProps {
  config: PipelineConfig;
}

function renderVerdictLabel(verdict: EngineVerdict) {
  if (verdict === 'CLEAN') {
    return (
      <span className="inline-flex items-center gap-1.5 text-emerald-700 font-semibold text-xs">
        <CheckCircle2 className="w-4 h-4 shrink-0" />
        <span>安全通过（0 威胁）</span>
      </span>
    );
  }
  if (verdict === 'THREAT_DETECTED') {
    return (
      <span className="inline-flex items-center gap-1.5 text-red-700 font-semibold text-xs">
        <ShieldAlert className="w-4 h-4 shrink-0" />
        <span>发现威胁告警</span>
      </span>
    );
  }
  if (verdict === 'SKIPPED') {
    return (
      <span className="inline-flex items-center gap-1.5 text-amber-700 font-medium text-xs">
        <AlertTriangle className="w-4 h-4 shrink-0" />
        <span>已跳过 / 未启用</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-red-700 font-medium text-xs">
      <AlertCircle className="w-4 h-4 shrink-0" />
      <span>执行异常</span>
    </span>
  );
}

export const ReportView: React.FC<ReportViewProps> = ({ config }) => {
  const [importedReport, setImportedReport] = useState<ScanReportData | null>(null);
  const [showPasteBox, setShowPasteBox] = useState(false);
  const [rawJsonInput, setRawJsonInput] = useState('');
  const [importError, setImportError] = useState<string>('');
  const [copiedNotice, setCopiedNotice] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const previewReport = useMemo(() => buildPreviewReport(config), [config]);
  const activeReport = importedReport ?? previewReport;
  const announcementText = useMemo(
    () => buildPlayerAnnouncement(activeReport),
    [activeReport],
  );

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result || '');
      const parsed = parseImportedReportJson(text);
      if (parsed.error) {
        setImportError(parsed.error);
      } else if (parsed.report) {
        setImportError('');
        setImportedReport(parsed.report);
        setShowPasteBox(false);
      }
    };
    reader.readAsText(file, 'utf-8');
    e.target.value = '';
  };

  const handleParsePastedJson = () => {
    const parsed = parseImportedReportJson(rawJsonInput);
    if (parsed.error) {
      setImportError(parsed.error);
    } else if (parsed.report) {
      setImportError('');
      setImportedReport(parsed.report);
      setShowPasteBox(false);
    }
  };

  const handleCopyAnnouncement = async () => {
    try {
      await navigator.clipboard.writeText(announcementText);
      setCopiedNotice(true);
      window.setTimeout(() => setCopiedNotice(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleCopySha = async () => {
    try {
      await navigator.clipboard.writeText(activeReport.apk.sha256);
      setCopiedSha(true);
      window.setTimeout(() => setCopiedSha(false), 1800);
    } catch {
      // Ignore clipboard failure
    }
  };

  const handleDownloadHtml = () => {
    const html = buildStandaloneHtmlCertificate(activeReport);
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `apk-scan-report-${activeReport.apk.versionLabel || 'latest'}.html`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const overallHeading =
    activeReport.overallStatus === 'CLEAN'
      ? {
          icon: <ShieldCheck className="w-6 h-6 text-emerald-700 shrink-0" />,
          label: '全部启用引擎检测通过（0 威胁）',
          textClass: 'text-emerald-800',
        }
      : activeReport.overallStatus === 'THREAT_DETECTED'
        ? {
            icon: <ShieldAlert className="w-6 h-6 text-red-700 shrink-0" />,
            label: '检测到潜在风险，请暂停分发并核查明细',
            textClass: 'text-red-800',
          }
        : {
            icon: <AlertTriangle className="w-6 h-6 text-amber-700 shrink-0" />,
            label: '云端查毒已完成（部分引擎跳过或需关注）',
            textClass: 'text-amber-800',
          };

  return (
    <div className="space-y-6">
      {/* Top Import / Mode Toolbar */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1">
            <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-slate-900">
              {activeReport.isPreview ? '查毒报告效果预览' : '真实云端查毒报告'}
            </h1>
            <p className="text-sm text-slate-600">
              {activeReport.isPreview
                ? '以下为你按当前配置运行 GitHub Actions 后生成的报告样式预览。运行完成后，可导入产物中的 scan-report.json 渲染真实凭证并生成玩家公示文案。'
                : '当前展示来自你导入的真实 scan-report.json 数据，可直接导出离线 HTML 报告或复制公示文案发给玩家。'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              onChange={handleFileUpload}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-2 min-h-[44px] px-4 py-2 text-xs font-semibold bg-blue-700 hover:bg-blue-800 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileUp className="w-4 h-4" />
              <span>导入 scan-report.json</span>
            </button>

            <button
              type="button"
              onClick={() => setShowPasteBox((v) => !v)}
              className="inline-flex items-center gap-1.5 min-h-[44px] px-3.5 py-2 text-xs font-medium bg-slate-100 hover:bg-slate-200 text-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>{showPasteBox ? '收起粘贴框' : '粘贴 JSON 文本'}</span>
            </button>

            <button
              type="button"
              onClick={handleDownloadHtml}
              className="inline-flex items-center gap-1.5 min-h-[44px] px-3.5 py-2 text-xs font-medium bg-slate-100 hover:bg-slate-200 text-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-4 h-4" />
              <span>导出 HTML</span>
            </button>

            {importedReport && (
              <button
                type="button"
                onClick={() => {
                  setImportedReport(null);
                  setImportError('');
                }}
                className="inline-flex items-center gap-1.5 min-h-[44px] px-3 py-2 text-xs font-medium text-slate-600 hover:text-slate-900 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>返回预览</span>
              </button>
            )}
          </div>
        </div>

        {showPasteBox && (
          <div className="pt-3 border-t border-slate-100 space-y-2.5">
            <label htmlFor="json-paste" className="block text-xs font-medium text-slate-700">
              粘贴 GitHub Actions 产物中的 scan-report.json 完整内容
            </label>
            <textarea
              id="json-paste"
              rows={5}
              value={rawJsonInput}
              onChange={(e) => setRawJsonInput(e.target.value)}
              placeholder='{"generatedAt": "...", "overallStatus": "CLEAN", "apk": { ... }}'
              className="w-full p-3 text-xs font-mono bg-slate-50 border border-slate-300 rounded-lg text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-700/20 focus:border-blue-700"
            />
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleParsePastedJson}
                className="min-h-[40px] px-4 py-2 text-xs font-semibold bg-slate-900 hover:bg-slate-800 text-white rounded-lg transition-colors cursor-pointer"
              >
                解析并渲染报告
              </button>
              <button
                type="button"
                onClick={() => {
                  setRawJsonInput('');
                  setImportError('');
                }}
                className="min-h-[40px] px-3 py-2 text-xs font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
              >
                清空
              </button>
            </div>
          </div>
        )}

        {importError && (
          <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-700 flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{importError}</span>
          </div>
        )}
      </section>

      {/* Rendered Report Sheet */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-8 bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
          {/* Verdict Banner */}
          <div className="p-5 sm:p-6 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 tabular-nums">
              <span>
                {activeReport.isPreview ? '模拟示例数据（随左侧配置实时更新）' : '已验证真实扫描结果'}
                {' · '}
                {activeReport.generatedAt}
              </span>
              {activeReport.workflowRunUrl && !activeReport.isPreview && (
                <a
                  href={activeReport.workflowRunUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-blue-700 hover:underline font-medium"
                >
                  <span>GitHub Actions 原始日志</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              )}
            </div>

            <div className="flex items-center gap-2.5">
              {overallHeading.icon}
              <h2 className={`text-lg sm:text-xl font-bold ${overallHeading.textClass}`}>
                {overallHeading.label}
              </h2>
            </div>

            {/* Key KPI Strip */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-3 border-t border-slate-100">
              <div>
                <div className="text-xs text-slate-500">APK 体积</div>
                <div className="mt-0.5 text-base font-bold text-slate-900 font-mono tabular-nums">
                  {formatBytes(activeReport.apk.sizeBytes)}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500">核心代码审计包</div>
                <div className="mt-0.5 text-base font-bold text-slate-900 font-mono tabular-nums">
                  {formatBytes(activeReport.apk.codeBundleBytes)}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500">DEX / 原生 SO</div>
                <div className="mt-0.5 text-base font-bold text-slate-900 font-mono tabular-nums">
                  {activeReport.apk.dexCount} / {activeReport.apk.soCount}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500">声明权限数</div>
                <div className="mt-0.5 text-base font-bold text-slate-900 font-mono tabular-nums">
                  {activeReport.apk.permissions.length} 项
                </div>
              </div>
            </div>
          </div>

          {/* Section 1: Engine Results Table */}
          <div className="p-5 sm:p-6 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">1. 三方权威引擎查毒明细</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-xs text-slate-500">
                    <th className="py-2.5 pr-4 font-medium">引擎</th>
                    <th className="py-2.5 pr-4 font-medium">状态</th>
                    <th className="py-2.5 pr-4 font-medium">特征库 / 模式</th>
                    <th className="py-2.5 font-medium">结果说明</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs sm:text-sm">
                  <tr>
                    <td className="py-3 pr-4 font-medium text-slate-900 whitespace-nowrap">
                      Microsoft Defender
                    </td>
                    <td className="py-3 pr-4 whitespace-nowrap">
                      {renderVerdictLabel(activeReport.defender.status)}
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                      {activeReport.defender.signatureVersion}
                    </td>
                    <td className="py-3 text-slate-600 min-w-[200px]">
                      {activeReport.defender.note || '-'}
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 pr-4 font-medium text-slate-900 whitespace-nowrap">
                      ClamAV (Linux)
                    </td>
                    <td className="py-3 pr-4 whitespace-nowrap">
                      {renderVerdictLabel(activeReport.clamav.status)}
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                      {activeReport.clamav.engineVersion}
                    </td>
                    <td className="py-3 text-slate-600 min-w-[200px]">
                      {activeReport.clamav.note || '-'}
                    </td>
                  </tr>
                  <tr>
                    <td className="py-3 pr-4 font-medium text-slate-900 whitespace-nowrap">
                      VirusTotal (70+ 引擎)
                    </td>
                    <td className="py-3 pr-4 whitespace-nowrap">
                      {renderVerdictLabel(activeReport.virustotal.status)}
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                      API v3 ({activeReport.virustotal.mode === 'bundle' ? '核心代码包' : '逐文件'})
                    </td>
                    <td className="py-3 text-slate-600 min-w-[200px]">
                      {activeReport.virustotal.note || '-'}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            {activeReport.virustotal.items.length > 0 && (
              <div className="pt-3 space-y-2">
                <div className="text-xs font-medium text-slate-500">VirusTotal 可复核对象</div>
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg">
                  {activeReport.virustotal.items.map((item, idx) => {
                    const total =
                      item.malicious + item.suspicious + item.harmless + item.undetected;
                    return (
                      <div
                        key={idx}
                        className="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="font-medium text-slate-900 truncate">{item.target}</div>
                          <div className="font-mono text-slate-500 tabular-nums mt-0.5">
                            {formatBytes(item.sizeBytes)} · 报毒 {item.malicious} / {total} 引擎
                          </div>
                        </div>
                        <a
                          href={item.permalink}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-blue-700 hover:underline font-medium whitespace-nowrap shrink-0"
                        >
                          <span>打开官方报告</span>
                          <ExternalLink className="w-3.5 h-3.5" />
                        </a>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* Section 2: APK Fingerprints & Cert */}
          <div className="p-5 sm:p-6 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">2. APK 完整性指纹与签名审计</h3>
            <dl className="divide-y divide-slate-100 text-xs sm:text-sm">
              <div className="py-2.5 grid grid-cols-1 sm:grid-cols-12 gap-1">
                <dt className="sm:col-span-3 text-slate-500">文件名 / 版本</dt>
                <dd className="sm:col-span-9 font-mono text-slate-900">
                  {activeReport.apk.fileName} ({activeReport.apk.versionLabel})
                </dd>
              </div>
              <div className="py-2.5 grid grid-cols-1 sm:grid-cols-12 gap-1">
                <dt className="sm:col-span-3 text-slate-500">包名与 SDK</dt>
                <dd className="sm:col-span-9 font-mono text-slate-900 tabular-nums">
                  {activeReport.apk.packageName} · Min {activeReport.apk.minSdk} / Target{' '}
                  {activeReport.apk.targetSdk}
                </dd>
              </div>
              <div className="py-2.5 grid grid-cols-1 sm:grid-cols-12 gap-1 items-start">
                <dt className="sm:col-span-3 text-slate-500">完整包 SHA-256</dt>
                <dd className="sm:col-span-9 flex items-start justify-between gap-2">
                  <span className="font-mono text-xs text-slate-800 break-all">
                    {activeReport.apk.sha256}
                  </span>
                  <button
                    type="button"
                    onClick={handleCopySha}
                    className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    {copiedSha ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedSha ? '已复制' : '复制'}</span>
                  </button>
                </dd>
              </div>
              <div className="py-2.5 grid grid-cols-1 sm:grid-cols-12 gap-1">
                <dt className="sm:col-span-3 text-slate-500">签名证书主体</dt>
                <dd className="sm:col-span-9 text-slate-800 break-all">
                  {activeReport.apk.certOwner}
                </dd>
              </div>
              <div className="py-2.5 grid grid-cols-1 sm:grid-cols-12 gap-1">
                <dt className="sm:col-span-3 text-slate-500">签名 SHA-256</dt>
                <dd className="sm:col-span-9 font-mono text-xs text-slate-700 break-all">
                  {activeReport.apk.certSha256}
                </dd>
              </div>
            </dl>

            <div className="pt-2">
              <div className="text-xs font-medium text-slate-500 mb-2">
                声明权限清单（{activeReport.apk.permissions.length} 项）
              </div>
              {activeReport.apk.permissions.length > 0 ? (
                <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 font-mono text-xs text-slate-700">
                  {activeReport.apk.permissions.map((perm) => (
                    <li key={perm} className="truncate py-1 px-2 bg-slate-50 rounded">
                      {perm}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-slate-500">未检测到声明权限。</p>
              )}
            </div>
          </div>
        </div>

        {/* Right: Player Shareable Copy Card */}
        <div className="xl:col-span-4 bg-white border border-slate-200 rounded-xl p-5 space-y-4 xl:sticky xl:top-20">
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-slate-900">玩家发布用查毒说明</h2>
            <p className="text-xs text-slate-500">
              适合直接发在 QQ 群、贴吧、TapTap 或网盘发布页，附带 SHA-256 与官方复核链接，打消玩家顾虑。
            </p>
          </div>

          <pre className="p-3.5 bg-slate-50 border border-slate-200 rounded-lg text-xs font-mono text-slate-800 whitespace-pre-wrap break-words leading-relaxed max-h-[380px] overflow-auto">
            {announcementText}
          </pre>

          <button
            type="button"
            onClick={handleCopyAnnouncement}
            className={`w-full min-h-[44px] inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold rounded-lg transition-colors cursor-pointer ${
              copiedNotice
                ? 'bg-emerald-700 text-white'
                : 'bg-slate-900 hover:bg-slate-800 text-white'
            }`}
          >
            {copiedNotice ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
            <span>{copiedNotice ? '已复制玩家公示文案' : '一键复制玩家公示文案'}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
