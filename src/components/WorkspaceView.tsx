import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import { PipelineConfig, VtUploadMode } from '../types';
import {
  DEFAULT_CONFIG,
  DEFAULT_DRIVE_URL,
  parseGoogleDriveInput,
} from '../utils/yamlGenerator';
import { YamlCodeViewer } from './YamlCodeViewer';

interface WorkspaceViewProps {
  config: PipelineConfig;
  yaml: string;
  onChange: (next: PipelineConfig) => void;
  onCopyYaml: () => void;
  onDownloadYaml: () => void;
  copied: boolean;
  onGoToGuide: () => void;
}

export const WorkspaceView: React.FC<WorkspaceViewProps> = ({
  config,
  yaml,
  onChange,
  onCopyYaml,
  onDownloadYaml,
  copied,
  onGoToGuide,
}) => {
  const [engineNotice, setEngineNotice] = useState<string>('');

  const driveParse = useMemo(
    () => parseGoogleDriveInput(config.driveInput),
    [config.driveInput],
  );

  const handleDriveInputChange = (value: string) => {
    const parsed = parseGoogleDriveInput(value);
    onChange({
      ...config,
      driveInput: value,
      driveFileId: parsed.valid ? parsed.fileId : config.driveFileId,
    });
  };

  const toggleEngine = (key: keyof PipelineConfig['engines']) => {
    const nextEngines = {
      ...config.engines,
      [key]: !config.engines[key],
    };
    const anyScan =
      nextEngines.defender || nextEngines.clamav || nextEngines.virustotal;
    if (!anyScan) {
      setEngineNotice('至少需保留一项核心查毒引擎（Defender、ClamAV 或 VirusTotal）。');
      return;
    }
    setEngineNotice('');
    onChange({ ...config, engines: nextEngines });
  };

  const setVtMode = (vtMode: VtUploadMode) => {
    onChange({ ...config, vtMode });
  };

  const toggleOutput = (key: keyof PipelineConfig['outputs']) => {
    onChange({
      ...config,
      outputs: {
        ...config.outputs,
        [key]: !config.outputs[key],
      },
    });
  };

  const enabledEngineCount = [
    config.engines.defender,
    config.engines.clamav,
    config.engines.virustotal,
  ].filter(Boolean).length;

  return (
    <div className="space-y-6">
      {/* Summary & Mobile Quick Action Strip */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1.5 max-w-2xl">
            <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-slate-900 [text-wrap:balance]">
              900MB+ 游戏 APK 云端自动查毒 YAML 已就绪
            </h1>
            <p className="text-sm text-slate-600 leading-relaxed">
              已预填你的 Google Drive 链接，并在 GitHub Actions 云端并行调度 Windows Defender、ClamAV（解除 25MB 限制）与 VirusTotal（自动提取 dex/so 绕开 650MB 上限），手机端全程零本地流量。
            </p>
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 pt-1 text-xs text-slate-500 tabular-nums">
              <span>当前已启用 {enabledEngineCount} 大权威查毒引擎</span>
              <span aria-hidden="true">·</span>
              <span>预计云端耗时 5–9 分钟</span>
              <span aria-hidden="true">·</span>
              <span>GitHub Actions 免费额度可用</span>
            </div>
          </div>

          <div className="flex flex-wrap sm:flex-nowrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={onCopyYaml}
              className={`flex-1 sm:flex-initial inline-flex items-center justify-center gap-2 min-h-[44px] px-5 py-2.5 text-sm font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                copied
                  ? 'bg-emerald-700 text-white'
                  : 'bg-blue-700 hover:bg-blue-800 text-white'
              }`}
            >
              {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
              <span>{copied ? '已复制 YAML' : '复制现成 YAML'}</span>
            </button>
            <button
              type="button"
              onClick={onDownloadYaml}
              className="inline-flex items-center justify-center gap-2 min-h-[44px] px-4 py-2.5 text-sm font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-4 h-4" />
              <span>下载文件</span>
            </button>
            <button
              type="button"
              onClick={onGoToGuide}
              className="inline-flex items-center justify-center min-h-[44px] px-4 py-2.5 text-sm font-medium text-blue-700 hover:bg-blue-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              手机部署步骤 →
            </button>
          </div>
        </div>

        {/* 3-stage pipeline flow summary */}
        <div className="mt-5 pt-5 border-t border-slate-100 grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
          <div>
            <div className="text-xs font-semibold text-slate-500">01. 云盘直连与校验</div>
            <div className="mt-1 font-medium text-slate-900">gdown 自动拉取 + ZIP 魔数验证</div>
            <p className="mt-0.5 text-xs text-slate-500">
              自动绕过 Google Drive 大文件查毒确认页，并拦截未开放公开权限导致的 HTML 误下载。
            </p>
          </div>
          <div>
            <div className="text-xs font-semibold text-slate-500">02. 双机并行深度扫描</div>
            <div className="mt-1 font-medium text-slate-900">Windows + Linux 同时执行</div>
            <p className="mt-0.5 text-xs text-slate-500">
              Defender 与 ClamAV 全量扫描原始包及解包文件；提取全部 dex/so 打包上传 VirusTotal 70+ 引擎。
            </p>
          </div>
          <div>
            <div className="text-xs font-semibold text-slate-500">03. 双通道报告公示</div>
            <div className="mt-1 font-medium text-slate-900">手机直看 + 仓库公开链接</div>
            <p className="mt-0.5 text-xs text-slate-500">
              自动输出 Actions 页面摘要、90 天 HTML/JSON 附件，并提交 Markdown 报告到仓库供玩家核验。
            </p>
          </div>
        </div>
      </section>

      {/* Main 2-column split: Config left (5 cols) + YAML right (7 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Configurator */}
        <div className="xl:col-span-5 space-y-5">
          {/* Block 1: Source & APK info */}
          <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-slate-900">1. 云盘链接与 APK 信息</h2>
              <button
                type="button"
                onClick={() => onChange(DEFAULT_CONFIG)}
                className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-slate-900 min-h-[36px] px-2 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>恢复默认</span>
              </button>
            </div>

            <div>
              <label
                htmlFor="drive-url"
                className="block text-xs font-medium text-slate-700 mb-1.5"
              >
                Google Drive 分享链接或 File ID
              </label>
              <input
                id="drive-url"
                type="text"
                value={config.driveInput}
                onChange={(e) => handleDriveInputChange(e.target.value)}
                placeholder={DEFAULT_DRIVE_URL}
                className="w-full min-h-[44px] px-3 py-2 text-sm font-mono bg-slate-50 border border-slate-300 rounded-lg text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-700/20 focus:border-blue-700"
              />
              {driveParse.valid ? (
                <div className="mt-2 flex items-start gap-1.5 text-xs text-emerald-700">
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                  <span className="break-all">
                    已提取 File ID：<span className="font-mono font-medium">{driveParse.fileId}</span>
                  </span>
                </div>
              ) : (
                <div className="mt-2 flex items-start gap-1.5 text-xs text-red-700">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{driveParse.reason}</span>
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <div>
                <label
                  htmlFor="apk-name"
                  className="block text-xs font-medium text-slate-700 mb-1.5"
                >
                  APK 文件名（报告展示）
                </label>
                <input
                  id="apk-name"
                  type="text"
                  value={config.apkFileName}
                  onChange={(e) => onChange({ ...config, apkFileName: e.target.value })}
                  className="w-full min-h-[44px] px-3 py-2 text-sm font-mono bg-slate-50 border border-slate-300 rounded-lg text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-700/20 focus:border-blue-700"
                />
              </div>
              <div>
                <label
                  htmlFor="version-label"
                  className="block text-xs font-medium text-slate-700 mb-1.5"
                >
                  游戏版本号
                </label>
                <input
                  id="version-label"
                  type="text"
                  value={config.versionLabel}
                  onChange={(e) => onChange({ ...config, versionLabel: e.target.value })}
                  className="w-full min-h-[44px] px-3 py-2 text-sm font-mono bg-slate-50 border border-slate-300 rounded-lg text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-700/20 focus:border-blue-700"
                />
              </div>
            </div>
          </section>

          {/* Block 2: Antivirus Engines */}
          <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">2. 权威查毒引擎配置</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                默认全开。任意修改将立即同步至右侧 YAML 代码。
              </p>
            </div>

            {engineNotice && (
              <div className="p-3 bg-amber-50 border border-amber-200 rounded-lg text-xs text-amber-800 flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{engineNotice}</span>
              </div>
            )}

            <div className="divide-y divide-slate-100">
              <label className="flex items-start justify-between gap-3 py-3 cursor-pointer min-h-[56px]">
                <div className="space-y-0.5">
                  <div className="text-sm font-medium text-slate-900">Microsoft Windows Defender</div>
                  <div className="text-xs text-slate-500">
                    在 windows-latest 自动更新最新特征库，扫描原始 900MB APK 及全部解包文件。
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={config.engines.defender}
                  onChange={() => toggleEngine('defender')}
                  className="mt-1 h-5 w-5 rounded border-slate-300 text-blue-700 focus:ring-blue-700 shrink-0 cursor-pointer"
                />
              </label>

              <label className="flex items-start justify-between gap-3 py-3 cursor-pointer min-h-[56px]">
                <div className="space-y-0.5">
                  <div className="text-sm font-medium text-slate-900">ClamAV 开源引擎（大文件增强）</div>
                  <div className="text-xs text-slate-500">
                    显式设置 --max-filesize=2000M，避免默认跳过超过 25MB 的游戏大包。
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={config.engines.clamav}
                  onChange={() => toggleEngine('clamav')}
                  className="mt-1 h-5 w-5 rounded border-slate-300 text-blue-700 focus:ring-blue-700 shrink-0 cursor-pointer"
                />
              </label>

              <div className="py-3 space-y-3">
                <label className="flex items-start justify-between gap-3 cursor-pointer min-h-[48px]">
                  <div className="space-y-0.5">
                    <div className="text-sm font-medium text-slate-900">VirusTotal API v3（70+ 杀毒引擎）</div>
                    <div className="text-xs text-slate-500">
                      拆包提取 classes*.dex 与 lib/**/*.so 精准上传，生成官方复核链接；未配 Key 自动跳过不报错。
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={config.engines.virustotal}
                    onChange={() => toggleEngine('virustotal')}
                    className="mt-1 h-5 w-5 rounded border-slate-300 text-blue-700 focus:ring-blue-700 shrink-0 cursor-pointer"
                  />
                </label>

                {config.engines.virustotal && (
                  <div className="p-1 bg-slate-100 rounded-lg grid grid-cols-2 gap-1">
                    <button
                      type="button"
                      onClick={() => setVtMode('bundle')}
                      className={`min-h-[40px] px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                        config.vtMode === 'bundle'
                          ? 'bg-white text-slate-900 shadow-xs'
                          : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      核心代码打包上传（推荐）
                    </button>
                    <button
                      type="button"
                      onClick={() => setVtMode('per_file')}
                      className={`min-h-[40px] px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                        config.vtMode === 'per_file'
                          ? 'bg-white text-slate-900 shadow-xs'
                          : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      逐个 dex / so 上传
                    </button>
                  </div>
                )}
              </div>

              <label className="flex items-start justify-between gap-3 py-3 cursor-pointer min-h-[56px]">
                <div className="space-y-0.5">
                  <div className="text-sm font-medium text-slate-900">APK 签名证书与权限清单审计</div>
                  <div className="text-xs text-slate-500">
                    调用 aapt2 与 keytool 导出包名、目标 SDK、证书 SHA-256 及全部声明权限，大幅提高报告公信力。
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={config.engines.apkAudit}
                  onChange={() => toggleEngine('apkAudit')}
                  className="mt-1 h-5 w-5 rounded border-slate-300 text-blue-700 focus:ring-blue-700 shrink-0 cursor-pointer"
                />
              </label>
            </div>
          </section>

          {/* Block 3: Report Outputs */}
          <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
            <h2 className="text-base font-semibold text-slate-900">3. 查毒报告输出与分享</h2>
            <div className="divide-y divide-slate-100">
              <label className="flex items-start justify-between gap-3 py-3 cursor-pointer min-h-[52px]">
                <div className="space-y-0.5">
                  <div className="text-sm font-medium text-slate-900">Actions 运行页直看摘要</div>
                  <div className="text-xs text-slate-500">
                    写入 GITHUB_STEP_SUMMARY，手机打开 GitHub 页面即可直接查看完整表格。
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={config.outputs.stepSummary}
                  onChange={() => toggleOutput('stepSummary')}
                  className="mt-1 h-5 w-5 rounded border-slate-300 text-blue-700 focus:ring-blue-700 shrink-0 cursor-pointer"
                />
              </label>

              <label className="flex items-start justify-between gap-3 py-3 cursor-pointer min-h-[52px]">
                <div className="space-y-0.5">
                  <div className="text-sm font-medium text-slate-900">打包 HTML + JSON 附件（90 天）</div>
                  <div className="text-xs text-slate-500">
                    包含可离线分享的独立 HTML 报告，以及可导入本工坊生成玩家公告的 scan-report.json。
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={config.outputs.htmlArtifact}
                  onChange={() => toggleOutput('htmlArtifact')}
                  className="mt-1 h-5 w-5 rounded border-slate-300 text-blue-700 focus:ring-blue-700 shrink-0 cursor-pointer"
                />
              </label>

              <div className="py-3 space-y-2.5">
                <label className="flex items-start justify-between gap-3 cursor-pointer min-h-[48px]">
                  <div className="space-y-0.5">
                    <div className="text-sm font-medium text-slate-900">自动提交 Markdown 报告到仓库</div>
                    <div className="text-xs text-slate-500">
                      自动保存 reports/latest-scan-report.md 并推送回仓库，直接把页面链接发给玩家。
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={config.outputs.commitToRepo}
                    onChange={() => toggleOutput('commitToRepo')}
                    className="mt-1 h-5 w-5 rounded border-slate-300 text-blue-700 focus:ring-blue-700 shrink-0 cursor-pointer"
                  />
                </label>

                {config.outputs.commitToRepo && (
                  <div className="flex items-center gap-2">
                    <label
                      htmlFor="report-dir"
                      className="text-xs text-slate-600 whitespace-nowrap shrink-0"
                    >
                      保存目录：
                    </label>
                    <input
                      id="report-dir"
                      type="text"
                      value={config.reportDir}
                      onChange={(e) => onChange({ ...config, reportDir: e.target.value })}
                      className="flex-1 min-h-[40px] px-3 py-1.5 text-xs font-mono bg-slate-50 border border-slate-300 rounded-lg text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-700/20 focus:border-blue-700"
                    />
                  </div>
                )}
              </div>

              <label className="flex items-start justify-between gap-3 py-3 cursor-pointer min-h-[52px]">
                <div className="space-y-0.5">
                  <div className="text-sm font-medium text-slate-900">检测到威胁时标记任务失败</div>
                  <div className="text-xs text-slate-500">
                    先确保报告完整发布，随后返回非 0 退出码标红提醒，防止误发问题包。
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={config.failOnThreat}
                  onChange={() => onChange({ ...config, failOnThreat: !config.failOnThreat })}
                  className="mt-1 h-5 w-5 rounded border-slate-300 text-blue-700 focus:ring-blue-700 shrink-0 cursor-pointer"
                />
              </label>
            </div>
          </section>
        </div>

        {/* Right: Live YAML Output */}
        <div className="xl:col-span-7 space-y-3 xl:sticky xl:top-20">
          <YamlCodeViewer
            yaml={yaml}
            filePath={config.workflowFilePath}
            onCopy={onCopyYaml}
            onDownload={onDownloadYaml}
            copied={copied}
          />
          <div className="flex items-start gap-2.5 text-xs text-slate-600 px-1">
            <ShieldCheck className="w-4 h-4 text-emerald-700 shrink-0 mt-0.5" />
            <p>
              安全提示：本 YAML 不包含任何硬编码密钥；<span className="font-mono text-slate-800">VT_API_KEY</span> 仅通过 GitHub 加密 Secrets 注入。若暂不注册 VirusTotal，也可直接运行，流水线会自动完成 Defender + ClamAV + APK 签名审计。
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
