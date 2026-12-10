import type { ApiCode } from '../../api/types';
import { codeFileUrl } from './code-link';

export function RouteAliases({ code }: { code: ApiCode }) {
  return <ul className="m-0 flex list-none flex-wrap gap-x-3 gap-y-1 p-0">
    {code.next_route?.aliases?.map(alias => {
      const source = codeFileUrl({ ...code, file: alias.file, line: alias.line });
      return <li key={alias.path} className="min-w-0 [overflow-wrap:anywhere]">
        {source
          ? <a className="font-mono text-primary-text hover:underline" href={source} target="_blank" rel="noreferrer" title={`${alias.file}:${alias.line}`}>{alias.path}</a>
          : <code title={`${alias.file}:${alias.line}`}>{alias.path}</code>}
      </li>;
    })}
  </ul>;
}
