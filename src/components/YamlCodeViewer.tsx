import React, { useMemo, useRef, useState } from 'react';
import { Check, Copy, Download, Maximize2, Minimize2 } from 'lucide-react';

interface YamlCodeViewerProps {
  yaml: string;
  filePath: string;
  onCopy: () => void;
  onDownload: () => void;
  copied: boolean;
}

interface SectionJump {
  id: string;
  label: string;
  lineNumber: number;
}

function renderHighlightedLine(line: string): React.ReactNode {
  const trimmed = line.trimStart();
  if (trimmed.startsWith('#')) {
    return <span className="text-slate-400">{line}</span>;
  }

  // Match YAML key: value structure (outside deeply indented python/pwsh code)
  const keyMatch = line.match(/^(\s{0,8})(- )?([a-zA-Z0-9_-]+)(:)(.*)$/);
  if (keyMatch && !trimmed.startsWith('http')) {
    const [, indent, dash, key, colon, rest] = keyMatch;
    return (
      <>
        <span>{indent}</span>
        {dash && <span className="text-amber-300">{dash}</span>}
        <span className="text-sky-300">{key}</span>
        <span className="text-slate-400">{colon}</span>
        {highlightValue(rest)}
      </>
    );
  }

  return highlightValue(line);
}

function highlightValue(text: string): React.ReactNode {
  if (!text) return null;
  // Highlight GitHub Actions expressions ${{ ... }}
  const parts = text.split(/(\$\{\{[^}]+\}\})/g);
  return parts.map((part, idx) => {
    if (part.startsWith('${{') && part.endsWith('}}')) {
      return (
        <span key={idx} className="text-amber-300 font-medium">
          {part}
        </span>
      );
    }
    const trimmed = part.trim();
    if (
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith('"') && trimmed.endsWith('"'))
    ) {
      return (
        <span key={idx} className="text-emerald-300">
          {part}
        </span>
      );
    }
    if (trimmed === 'true' || trimmed === 'false') {
      return (
        <span key={idx} className="text-amber-200">
          {part}
        </span>
      );
    }
    return (
      <span key={idx} className="text-slate-200">
        {part}
      </span>
    );
  });
}

export const YamlCodeViewer: React.FC<YamlCodeViewerProps> = ({
  yaml,
  filePath,
  onCopy,
  onDownload,
  copied,
}) => {
  const [expanded, setExpanded] = useState(false);
  const [activeJump, setActiveJump] = useState<string>('top');
  const scrollContainerRef = useRef<HTMLDivElement>(null);

  const lines = useMemo(() => yaml.split('\n'), [yaml]);
  const byteSize = useMemo(() => new Blob([yaml]).size, [yaml]);

  const jumps = useMemo<SectionJump[]>(() => {
    const list: SectionJump[] = [{ id: 'top', label: '触发参数', lineNumber: 1 }];
    lines.forEach((line, i) => {
      if (line.startsWith('  defender_scan:')) {
        list.push({ id: 'defender', label: 'Defender', lineNumber: i + 1 });
      } else if (line.startsWith('  linux_scan:')) {
        list.push({ id: 'linux', label: 'ClamAV + VT', lineNumber: i + 1 });
      } else if (line.startsWith('  publish_report:')) {
        list.push({ id: 'publish', label: '报告发布', lineNumber: i + 1 });
      }
    });
    return list;
  }, [lines]);

  const handleJump = (jump: SectionJump) => {
    setActiveJump(jump.id);
    if (!scrollContainerRef.current) return;
    const rowHeight = 20;
    scrollContainerRef.current.scrollTo({
      top: Math.max(0, (jump.lineNumber - 2) * rowHeight),
      behavior: 'smooth',
    });
  };

  return (
    <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
      {/* Terminal header */}
      <div className="px-4 py-3 bg-slate-900 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="font-mono text-xs sm:text-sm font-medium text-slate-100 truncate">
            {filePath}
          </div>
          <div className="flex items-center gap-2 text-xs text-slate-400 mt-0.5 tabular-nums">
            <span>{lines.length} 行</span>
            <span aria-hidden="true">·</span>
            <span>{(byteSize / 1024).toFixed(1)} KB</span>
            <span aria-hidden="true">·</span>
            <span>UTF-8 YAML</span>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            className="hidden sm:inline-flex items-center justify-center gap-1.5 min-h-[38px] px-3 py-1.5 text-xs font-medium text-slate-300 bg-slate-800 hover:bg-slate-700 hover:text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            title={expanded ? '收起代码视口' : '展开全部代码'}
          >
            {expanded ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
            <span>{expanded ? '紧凑视图' : '展开视图'}</span>
          </button>

          <button
            type="button"
            onClick={onDownload}
            className="inline-flex items-center justify-center gap-1.5 min-h-[40px] sm:min-h-[38px] px-3.5 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>下载 .yml</span>
          </button>

          <button
            type="button"
            onClick={onCopy}
            className={`inline-flex items-center justify-center gap-1.5 min-h-[40px] sm:min-h-[38px] px-4 py-2 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              copied
                ? 'bg-emerald-600 text-white'
                : 'bg-blue-700 hover:bg-blue-600 text-white'
            }`}
          >
            {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? '已复制全文' : '一键复制 YAML'}</span>
          </button>
        </div>
      </div>

      {/* Quick section jump bar */}
      <div className="px-4 py-2 bg-slate-900/70 border-b border-slate-800 flex items-center gap-1.5 overflow-x-auto">
        <span className="text-xs text-slate-400 mr-1 whitespace-nowrap shrink-0">快速定位：</span>
        {jumps.map((jump) => (
          <button
            key={jump.id}
            type="button"
            onClick={() => handleJump(jump)}
            className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeJump === jump.id
                ? 'bg-slate-700 text-white'
                : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800'
            }`}
          >
            {jump.label}
          </button>
        ))}
      </div>

      {/* Code viewport */}
      <div
        ref={scrollContainerRef}
        className={`code-scroll overflow-auto font-mono text-[12px] leading-[20px] p-4 ${
          expanded ? 'max-h-[82vh]' : 'max-h-[480px] xl:max-h-[680px]'
        }`}
      >
        <table className="w-full border-collapse">
          <tbody>
            {lines.map((line, index) => (
              <tr key={index} className="hover:bg-slate-900/70">
                <td className="select-none pr-4 text-right text-slate-600 tabular-nums align-top w-10">
                  {index + 1}
                </td>
                <td className="whitespace-pre text-slate-200 align-top">
                  {renderHighlightedLine(line)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
