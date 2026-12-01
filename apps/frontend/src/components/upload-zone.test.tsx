import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { LangProvider } from '../i18n/i18n';
import { UploadZone } from './upload-zone';

const file = (name: string) => new File(['test'], name);
const leaf = (f: File) => ({ isFile: true, name: f.name, file: (resolve: (value: File) => void) => resolve(f) });
function directory(name: string, ...batches: unknown[][]) {
  return { name, isDirectory: true, createReader: () => ({ readEntries: (resolve: (list: unknown[]) => void) => resolve(batches.shift() ?? []) }) };
}

// jsdom lacks DataTransfer and its writable input.files bridge; Chrome covers the native bridge.
function dragInput(label: string) {
  const input = screen.getByLabelText(label, { selector: 'input' });
  Object.defineProperty(input, 'files', { writable: true, configurable: true, value: [] });
  return input;
}

it('delivers dropped files to the picker change handler without submitting the form', () => {
  const changed = vi.fn(), submitted = vi.fn();
  render(<LangProvider><form onSubmit={submitted}><UploadZone label="Spec" name="file" required multiple
    accept=".json" onChange={e => changed(Array.from(e.target.files ?? []))} /></form></LangProvider>);
  const input = dragInput('Spec');
  expect(input).toBeRequired();
  const files = [file('one.json'), file('two.json')];
  const dataTransfer = { types: ['Files'], files, items: [] };
  fireEvent.dragEnter(input, { dataTransfer });
  expect(screen.getByText('Drop here')).toBeVisible();
  fireEvent.drop(input, { dataTransfer });
  fireEvent.change(input, { target: { files } });
  expect(changed.mock.calls).toEqual([[files], [files]]);
  expect(submitted).not.toHaveBeenCalled();
});

it('delivers all folder batches with the paths expected by the existing code picker', async () => {
  class Transfer {
    files: File[] = [];
    items = { add: (value: File) => this.files.push(value) };
  }
  vi.stubGlobal('DataTransfer', Transfer);
  try {
    const changed = vi.fn();
    render(<LangProvider><UploadZone label="Project" accept=".zip" onChange={e => changed(Array.from(e.target.files ?? [], f => f.webkitRelativePath || f.name))}
      folderPicker={{ skipDirectory: n => n === '.git' }} /></LangProvider>);
    const zip = dragInput('Project');
    const trigger = screen.getByRole('button', { name: 'Project' });
    const click = vi.spyOn(zip, 'click');
    expect(screen.queryByRole('menuitem')).not.toBeInTheDocument();
    for (const [name, directory] of [['Choose a folder', true], ['Choose a zip file', false]] as const) {
      fireEvent.keyDown(trigger, { key: 'Enter' });
      fireEvent.click(await screen.findByRole('menuitem', { name }));
      await waitFor(() => expect(screen.queryByRole('menuitem')).not.toBeInTheDocument());
      expect(zip.hasAttribute('webkitdirectory')).toBe(directory);
    }
    expect(click).toHaveBeenCalledTimes(2);
    const root = directory('project', [directory('src', [leaf(file('index.ts'))]), directory('.git', [leaf(file('config'))])], [leaf(file('index.ts'))]);
    const folderItem = { kind: 'file', webkitGetAsEntry: () => root };
    const archive = file('one.zip');
    for (const files of [[archive, file('two.zip')], [file('single.ts')]]) {
      fireEvent.drop(zip, { dataTransfer: { files, items: [] } });
      expect(screen.getByRole('alert')).toHaveTextContent('Drop one ZIP file or one folder');
    }
    fireEvent.drop(zip, { dataTransfer: { files: [archive], items: [folderItem, { kind: 'file' }] } });
    expect(changed).not.toHaveBeenCalled();
    fireEvent.drop(zip, { dataTransfer: { files: [archive], items: [] } });
    expect(changed).toHaveBeenCalledWith(['one.zip']);
    fireEvent.drop(zip, { dataTransfer: { files: [], items: [folderItem] } });
    await waitFor(() => expect(changed).toHaveBeenCalledWith(['project/src/index.ts', 'project/index.ts']));
  } finally { vi.unstubAllGlobals(); }
});

it('keeps the existing selection on an invalid or disabled drop', () => {
  const changed = vi.fn();
  const zone = (disabled: boolean) => <LangProvider><UploadZone label="PDF" accept=".pdf" disabled={disabled} onChange={changed} /></LangProvider>;
  const { rerender } = render(zone(false));
  const input = dragInput('PDF');
  fireEvent.drop(input, { dataTransfer: { files: [file('a.pdf'), file('b.pdf')] } });
  expect(screen.getByRole('alert')).toHaveTextContent('Choose one file');
  rerender(zone(true));
  fireEvent.drop(input, { dataTransfer: { files: [file('a.pdf')] } });
  expect(changed).not.toHaveBeenCalled();
});

it('uses the picker extension filter for drops and manual selections even when MIME matches', () => {
  const changed = vi.fn();
  render(<LangProvider><UploadZone label="Spec" accept=".json" multiple onChange={changed} /></LangProvider>);
  const input = dragInput('Spec') as HTMLInputElement;
  expect(input.accept).toBe('.json');
  const valid = [file('api.v2.JSON')];
  fireEvent.drop(input, { dataTransfer: { files: valid } });
  const wrong = new File(['{}'], 'api.json.txt', { type: 'application/json' });
  fireEvent.click(input);
  fireEvent.change(input, { target: { files: [wrong] } });
  expect(input.files).toEqual(valid);
  expect(screen.getByRole('alert')).toHaveTextContent('api.json.txt');
  fireEvent.drop(input, { dataTransfer: { files: [...valid, wrong] } });
  expect(input.files).toEqual(valid);
  expect(changed).toHaveBeenCalledTimes(1);
  fireEvent.drop(input, { dataTransfer: { files: valid } });
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});
