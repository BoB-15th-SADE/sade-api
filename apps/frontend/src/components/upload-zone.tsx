import { useId, useRef, useState, type DragEvent, type InputHTMLAttributes, type RefObject } from 'react';
import { ArrowDownToLine, LoaderCircle, Upload, type LucideIcon } from 'lucide-react';
import { useT } from '../i18n/i18n';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from './ui/dropdown-menu';
import { cn } from '../lib/utils';

async function readFolder(root: FileSystemDirectoryEntry, skip?: (name: string) => boolean) {
  const transfer = new DataTransfer();
  async function visit(entry: FileSystemEntry, path: string) {
    if (entry.isFile) {
      const file = await new Promise<File>((resolve, reject) => (entry as FileSystemFileEntry).file(resolve, reject));
      // Directory pickers supply this path; dropped entries supply it separately.
      Object.defineProperty(file, 'webkitRelativePath', { value: path, configurable: true });
      transfer.items.add(file);
    } else if (entry.isDirectory) {
      const reader = (entry as FileSystemDirectoryEntry).createReader();
      for (;;) {
        const batch = await new Promise<FileSystemEntry[]>((resolve, reject) => reader.readEntries(resolve, reject));
        if (!batch.length) break;
        for (const child of batch) {
          if (child.isDirectory && skip?.(child.name)) continue;
          await visit(child, path + '/' + child.name);
        }
      }
    }
  }
  await visit(root, root.name);
  return transfer.files;
}

export function uploadSize(bytes: number) {
  if (bytes < 1000) return bytes + ' B';
  if (bytes < 1_000_000) return Math.ceil(bytes / 1000) + ' kB';
  return (bytes / 1_000_000).toFixed(1) + ' MB';
}

export function matchesExtension(name: string, accept: string) {
  const lower = name.toLowerCase();
  return accept.split(',').some(extension => lower.endsWith(extension));
}

interface ZoneProps extends Pick<InputHTMLAttributes<HTMLInputElement>, 'id' | 'name' | 'multiple' | 'required' | 'disabled' | 'onChange'> {
  accept: string;
  // CSV reports skipped files individually and enforces the limit on the original batch.
  validateBatchInHandler?: boolean;
  label: string;
  selectedName?: string;
  layout?: 'panel' | 'row' | 'inline';
  icon?: LucideIcon;
  detail?: string;
  folderPicker?: {
    skipDirectory: (name: string) => boolean;
  };
  inputRef?: RefObject<HTMLInputElement | null>;
}

export function UploadZone({ label, selectedName, layout = 'row', icon: Icon = Upload, detail, folderPicker, inputRef, accept, validateBatchInHandler, ...props }: ZoneProps) {
  const t = useT(), hintId = useId(), depth = useRef(0), localRef = useRef<HTMLInputElement>(null);
  const previousFiles = useRef<FileList | null>(null);
  const ref = inputRef ?? localRef;
  const [over, setOver] = useState(false), [reading, setReading] = useState(false), [error, setError] = useState('');
  const Symbol = reading ? LoaderCircle : over ? ArrowDownToLine : Icon;

  function browse(directory: boolean) {
    const input = ref.current;
    if (!input) return;
    input.toggleAttribute('webkitdirectory', directory);
    input.accept = directory ? '' : accept;
    input.click();
  }

  async function drop(event: DragEvent) {
    event.preventDefault();
    depth.current = 0; setOver(false); setError('');
    const entries = Array.from(event.dataTransfer.items ?? []).filter(i => i.kind === 'file').map(i => i.webkitGetAsEntry?.());
    let files = event.dataTransfer.files;
    const hasDirectory = entries.some(entry => entry?.isDirectory);
    const input = ref.current;
    if (!input || input.matches(':disabled') || reading) return;
    const form = input.form ?? input;
    let superseded = false;
    const cancel = () => { superseded = true; };
    try {
      if (folderPicker && (entries.length > 1 || files.length > 1 || (!hasDirectory && files.length === 1 && !/\.zip$/i.test(files[0]!.name)))) {
        setError(t('Drop one ZIP file or one folder at a time.')); return;
      }
      if (folderPicker && hasDirectory) {
        const root = entries[0];
        form.addEventListener('change', cancel);
        form.addEventListener('submit', cancel);
        setReading(true);
        files = await readFolder(root as FileSystemDirectoryEntry, folderPicker.skipDirectory);
        if (superseded || !input.isConnected || input.matches(':disabled')) return;
      } else if (hasDirectory) {
        setError(t('Choose files instead of a folder.')); return;
      } else if (!input.multiple && files.length > 1) {
        setError(t('Choose one file at a time.')); return;
      }
      if (!files.length) return;
      // Both selection methods use the same native form, validation and page handler.
      previousFiles.current = input.files;
      input.files = files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    } catch {
      setError(t('Could not read the selection. Choose it again.'));
    } finally {
      form.removeEventListener('change', cancel);
      form.removeEventListener('submit', cancel);
      setReading(false);
    }
  }

  return <div className="grid min-w-0 gap-2">
    <div className={cn('relative flex min-w-0 items-center gap-3 rounded-lg border transition-colors motion-reduce:transition-none focus-within:ring-2 focus-within:ring-ring',
      layout === 'panel' ? 'min-h-32 flex-col justify-center gap-2 px-4 py-4 text-center' :
        layout === 'inline' ? 'min-h-11 gap-2 px-2.5 py-1.5' : 'min-h-16 px-3.5 py-2.5',
      selectedName ? 'border-solid' : 'border-dashed',
      over ? 'border-brand bg-primary-soft ring-2 ring-inset ring-brand/30' : 'border-input bg-sunk/35 hover:border-brand hover:bg-primary-soft/60')}
      onDragEnter={e => { e.preventDefault(); if (!ref.current?.matches(':disabled') && e.dataTransfer.types.includes('Files')) { depth.current++; setOver(true); } }}
      onDragOver={e => { e.preventDefault(); e.dataTransfer.dropEffect = ref.current?.matches(':disabled') ? 'none' : 'copy'; }}
      onDragLeave={e => { e.preventDefault(); depth.current = Math.max(0, depth.current - 1); if (!depth.current) setOver(false); }}
      onDrop={drop}>
      <input {...props} accept={accept} type="file" ref={ref} hidden={!!folderPicker} aria-label={label} aria-describedby={hintId}
        onClick={event => { previousFiles.current = event.currentTarget.files; }}
        onChange={event => {
          const input = event.currentTarget;
          const files = Array.from(input.files ?? []);
          const folder = folderPicker && files.every(file => Boolean(file.webkitRelativePath));
          const invalid = !folder && !validateBatchInHandler && files.find(file => !matchesExtension(file.name, accept));
          if (invalid) {
            if (previousFiles.current) input.files = previousFiles.current;
            else input.value = '';
            setError(t('{name}: allowed extensions are {extensions}.', { name: invalid.name, extensions: accept.split(',').join(', ') }));
          } else {
            setError('');
            props.onChange?.(event);
          }
          previousFiles.current = input.files;
        }}
        className={folderPicker ? undefined : 'absolute inset-0 z-10 h-full w-full cursor-pointer opacity-0 disabled:cursor-default'} />
      {folderPicker && <DropdownMenu>
        <DropdownMenuTrigger type="button" disabled={props.disabled} aria-label={label} aria-describedby={hintId}
          className="absolute inset-0 z-10 cursor-pointer rounded-lg focus-visible:outline-none" />
        <DropdownMenuContent align="center">
          <DropdownMenuItem onSelect={() => browse(false)}>{t('Choose a zip file')}</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => browse(true)}>{t('Choose a folder')}</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>}
      <span aria-hidden className={cn('grid shrink-0 place-items-center rounded-lg bg-primary-soft text-brand', layout === 'inline' ? 'size-7' : 'size-9', over && 'bg-primary text-primary-foreground')}>
        <Symbol className={cn(layout === 'inline' ? 'size-4' : 'size-5', reading && 'motion-safe:animate-spin')} strokeWidth={1.7} />
      </span>
      <span className="grid min-w-0 max-w-full gap-0.5">
        <span className="truncate text-sm font-medium" title={selectedName}>{reading ? t('Reading files…') : over ? t('Drop here') : selectedName || label}</span>
        <span className="text-xs text-muted-foreground" id={hintId}>{detail || (selectedName ? t('Click or drop to replace') : folderPicker ? t('Click to browse') : t('Drag files here or click to browse'))}</span>
      </span>
    </div>
    {error && <p role="alert" className="m-0 text-xs text-danger">{error}</p>}
  </div>;
}
