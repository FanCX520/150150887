import React, { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  FileCode2,
  FileText,
  ListChecks,
} from 'lucide-react';
import { ActiveTab, PipelineConfig } from './types';
import { DEFAULT_CONFIG, generateWorkflowYaml } from './utils/yamlGenerator';
import { WorkspaceView } from './components/WorkspaceView';
import { MobileGuideView } from './components/MobileGuideView';
import { ReportView } from './components/ReportView';

const NAV_ITEMS: { id: ActiveTab; label: string; mobileLabel: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'workspace', label: 'YAML 配置工作台', mobileLabel: '配置 YAML', icon: FileCode2 },
  { id: 'guide', label: '手机端部署清单', mobileLabel: '手机部署', icon: ListChecks },
  { id: 'report', label: '查毒报告与导入', mobileLabel: '查毒报告', icon: FileText },
];

async function copyTextSafe(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('workspace');
  const [config, setConfig] = useState<PipelineConfig>(DEFAULT_CONFIG);
  const [copiedYaml, setCopiedYaml] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const yaml = useMemo(() => generateWorkflowYaml(config), [config]);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    window.setTimeout(() => {
      setToastMessage((prev) => (prev === msg ? null : prev));
    }, 2200);
  };

  const handleCopyYaml = async () => {
    const ok = await copyTextSafe(yaml);
    if (ok) {
      setCopiedYaml(true);
      showToast('已复制完整 GitHub Actions YAML，可直接粘贴到仓库');
      window.setTimeout(() => setCopiedYaml(false), 1800);
    } else {
      showToast('自动复制受限，请直接点击下载 .yml 文件');
    }
  };

  const handleDownloadYaml = () => {
    const blob = new Blob([yaml], { type: 'text/yaml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'apk-virus-scan.yml';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('已下载 apk-virus-scan.yml');
  };

  const activeNav = NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0];

  const handleTabChange = (tab: ActiveTab) => {
    setActiveTab(tab);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 bg-white border-r border-slate-200 sticky top-0 h-screen">
        <div className="h-14 px-5 flex items-center border-b border-slate-200">
          <span className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap">
            APK 云端查毒工坊
          </span>
        </div>

        <nav className="flex-1 p-3 space-y-1" aria-label="主导航">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleTabChange(item.id)}
                className={`w-full min-h-[44px] px-3 py-2.5 rounded-lg flex items-center gap-3 text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  isActive
                    ? 'bg-blue-50 text-blue-800'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 text-xs text-slate-500 space-y-1.5">
          <div className="font-medium text-slate-700">当前目标文件 ID</div>
          <div className="font-mono text-[11px] text-slate-600 break-all">
            {config.driveFileId || '未设置'}
          </div>
          <div className="pt-1 text-[11px] text-slate-400">
            Defender · ClamAV · VirusTotal
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar (Desktop Breadcrumb + Mobile Compact Bar) */}
        <header className="sticky top-0 z-30 h-[52px] lg:h-14 bg-white/95 backdrop-blur-sm border-b border-slate-200 px-4 sm:px-6 flex items-center justify-between gap-4">
          <div className="min-w-0 flex items-center gap-2 text-sm">
            <span className="font-bold text-slate-900 whitespace-nowrap shrink-0 lg:hidden">
              APK 云端查毒工坊
            </span>
            <span className="hidden lg:inline text-slate-500 whitespace-nowrap">
              GitHub Actions 流水线
            </span>
            <span className="hidden lg:inline text-slate-300" aria-hidden="true">
              /
            </span>
            <span className="hidden lg:inline font-semibold text-slate-900 truncate">
              {activeNav.label}
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleCopyYaml}
              className={`inline-flex items-center justify-center gap-1.5 min-h-[38px] px-3.5 py-1.5 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                copiedYaml
                  ? 'bg-emerald-700 text-white'
                  : 'bg-blue-700 hover:bg-blue-800 text-white'
              }`}
            >
              {copiedYaml ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedYaml ? '已复制' : '复制 YAML'}</span>
            </button>
          </div>
        </header>

        {/* Main Scroll Viewport */}
        <main className="flex-1 w-full max-w-[1280px] mx-auto px-4 sm:px-6 py-5 sm:py-6 pb-24 lg:pb-10">
          {activeTab === 'workspace' && (
            <WorkspaceView
              config={config}
              yaml={yaml}
              onChange={setConfig}
              onCopyYaml={handleCopyYaml}
              onDownloadYaml={handleDownloadYaml}
              copied={copiedYaml}
              onGoToGuide={() => handleTabChange('guide')}
            />
          )}
          {activeTab === 'guide' && (
            <MobileGuideView
              config={config}
              onCopyYaml={handleCopyYaml}
              copiedYaml={copiedYaml}
              onGoToReport={() => handleTabChange('report')}
            />
          )}
          {activeTab === 'report' && <ReportView config={config} />}
        </main>
      </div>

      {/* Mobile Bottom Tab Bar (Thumb Zone) */}
      <nav
        aria-label="移动端主导航"
        className="lg:hidden fixed bottom-0 left-0 right-0 z-40 h-[58px] bg-white/95 backdrop-blur-md border-t border-slate-200 grid grid-cols-3"
      >
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => handleTabChange(item.id)}
              className={`flex flex-col items-center justify-center gap-0.5 min-h-[48px] transition-colors cursor-pointer ${
                isActive ? 'text-blue-700 font-semibold' : 'text-slate-500'
              }`}
            >
              <Icon className="w-5 h-5" />
              <span className="text-[11px] leading-tight whitespace-nowrap">{item.mobileLabel}</span>
            </button>
          );
        })}
      </nav>

      {/* Lightweight Toast */}
      {toastMessage && (
        <div
          role="status"
          className="fixed bottom-[72px] lg:bottom-6 left-1/2 -translate-x-1/2 z-50 px-4 py-2.5 bg-slate-900 text-white text-xs font-medium rounded-lg shadow-lg whitespace-nowrap"
        >
          {toastMessage}
        </div>
      )}
    </div>
  );
}
