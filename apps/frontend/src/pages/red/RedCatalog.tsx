import { useId, useRef, useState } from 'react';
import { BookOpen, ChevronRight, Search, X } from 'lucide-react';
import { Button } from '../../components/ui/button';
import { Input } from '../../components/ui/input';
import { aktoCatalog, bundledTemplateForTitle } from './akto-catalog';
import type { AktoTemplate } from './AktoDastPanel';
import { passiveCategories } from './passiveChecks';
import { useRedWords } from './words';

function searchText(value: string) {
  return value.normalize('NFKC').toLowerCase().replace(/\s+/g, '');
}

const totalTests = aktoCatalog.reduce((total, category) => total + category.tests.length, 0);

export function RedCatalog({ openResponse, templates, selectTemplate }: {
  openResponse: (category?: string) => void;
  templates?: AktoTemplate[];
  selectTemplate: (id: string) => void;
}) {
  const words = useRedWords();
  const testsHeading = useId();
  const search = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<string>();
  const term = searchText(query);
  const matches = aktoCatalog.flatMap(category => {
    const matchesCategory = [category.name, category.nameKo].some(name => searchText(name).includes(term));
    const tests = matchesCategory ? category.tests : category.tests.filter(test => searchText(test).includes(term));
    return matchesCategory || tests.length ? [{ ...category, matchingTests: tests }] : [];
  });
  const current = matches.find(category => category.id === selected) ?? matches[0];
  const responseCategory = passiveCategories.find(category => category.id === current?.id)?.id;
  const executableTitles = aktoCatalog.flatMap(category => category.tests)
    .filter(title => templates?.some(template => template.id === bundledTemplateForTitle[title] && template.executable)).length;
  const formatCounts = (categories: number, tests: number) => words(
    `카테고리 ${categories}개 / 항목 ${tests}개`,
    `${categories} ${categories === 1 ? 'category' : 'categories'} / ${tests} ${tests === 1 ? 'entry' : 'entries'}`,
  );
  const formatTestCount = (tests: number) => words(`${tests}개`, String(tests));
  function clearSearch() {
    setQuery('');
    search.current?.focus();
  }

  return <section className="@container min-w-0 overflow-hidden rounded-md border border-line bg-card">
    <header className="flex flex-wrap items-start justify-between gap-x-5 gap-y-3 border-b border-line p-4 sm:p-5">
      <div className="min-w-0 space-y-1.5">
        <h2 className="flex flex-wrap items-center gap-x-2 gap-y-1 text-base font-semibold">
          {words('Akto 점검 항목', 'Akto check entries')}
          <span className="rounded border border-line bg-sunk px-2 py-0.5 text-xs font-medium text-muted-foreground">
            {words('실행 정의 대조', 'Execution coverage')}
          </span>
        </h2>
        <p className="text-sm text-muted-foreground">
          {words(`185개 항목 중 ${executableTitles}개는 연결된 YAML로 실행할 수 있습니다. 나머지는 실제 실행 정의가 준비되지 않았습니다.`,
            `${executableTitles} of 185 entries have executable YAML. The rest need runnable definitions.`)}
        </p>
      </div>
      <Button type="button" variant="outline" size="sm" onClick={() => openResponse()}>
        {words('응답 점검 열기', 'Open response checks')}
      </Button>
    </header>

    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line p-4 sm:px-5">
      <div className="relative w-full @[620px]:max-w-80">
        <Search aria-hidden="true" className="pointer-events-none absolute start-2.5 top-2.5 size-4 text-muted-foreground" />
        <Input ref={search} type="search" value={query} onChange={event => setQuery(event.currentTarget.value)}
          aria-label={words('카테고리와 항목 검색', 'Search categories and entries')}
          placeholder={words('카테고리 또는 항목 이름', 'Category or entry name')}
          className="h-9 ps-8 pe-8 [&::-webkit-search-cancel-button]:appearance-none" />
        {query && <Button type="button" size="icon-sm" variant="ghost" className="absolute end-0.5 top-0.5"
          aria-label={words('검색어 지우기', 'Clear search')} onClick={clearSearch}><X /></Button>}
      </div>
      <p aria-live="polite" className="text-sm tabular-nums text-muted-foreground">
        {term ? words('검색 결과 / ', 'Matches / ') : ''}
        {term ? formatCounts(matches.length, matches.reduce((total, category) => total + category.matchingTests.length, 0))
          : formatCounts(aktoCatalog.length, totalTests)}
      </p>
    </div>

    {current ? <div className="grid @[740px]:grid-cols-[minmax(16rem,1fr)_minmax(0,2fr)]">
      <div className="min-w-0 border-b border-line @[740px]:border-e @[740px]:border-b-0">
        <h3 className="border-b border-line bg-sunk px-4 py-2 text-xs font-semibold text-muted-foreground sm:px-5">
          {words('카테고리', 'Categories')}
        </h3>
        <ul className="max-h-64 divide-y divide-line overflow-y-auto @[740px]:max-h-[32rem]">
          {matches.map(category => {
            const active = current.id === category.id;
            return <li key={category.id}>
              <button type="button" aria-pressed={active} onClick={() => setSelected(category.id)}
                className={'flex min-h-11 w-full items-center gap-3 border-s-2 px-3.5 py-2.5 text-start text-sm focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring sm:px-4.5 ' +
                  (active ? 'border-danger bg-danger-bg/50 font-medium' : 'border-transparent hover:bg-hover')}>
                <span className="flex-1 [overflow-wrap:anywhere]">{words(category.nameKo, category.name)}</span>
                <span className="shrink-0 text-xs tabular-nums text-muted-foreground">{formatTestCount(category.matchingTests.length)}</span>
                <ChevronRight className={`size-4 shrink-0 ${active ? 'text-danger' : 'text-muted-foreground'}`} aria-hidden="true" />
              </button>
            </li>;
          })}
        </ul>
      </div>
      <section aria-labelledby={testsHeading} className="min-w-0">
        <header className="border-b border-line bg-sunk px-4 py-3 sm:px-5">
          <h3 id={testsHeading} className="text-sm font-semibold [overflow-wrap:anywhere]">{words(current.nameKo, current.name)}</h3>
          {current.name !== current.nameKo && <p className="mt-0.5 text-xs text-muted-foreground [overflow-wrap:anywhere]">
            {words(current.name, current.nameKo)}
          </p>}
          <p className="mt-2 text-sm text-muted-foreground">{words(current.reviewKo, current.reviewEn)}</p>
          {responseCategory && <Button type="button" variant="outline" size="sm" className="mt-3" onClick={() => openResponse(responseCategory)}>
            {words('이 카테고리의 응답 점검 열기', 'Open response checks for this category')}
          </Button>}
        </header>
        <div key={current.id} role="region" aria-label={words('세부 항목 목록', 'Catalog entries')}
          tabIndex={0} className="max-h-[32rem] overflow-y-auto focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring">
          {current.matchingTests.length > 0 ? <ul className="divide-y divide-line">
            {current.matchingTests.map((test, index) => {
              const templateId = bundledTemplateForTitle[test];
              const template = templates?.find(item => item.id === templateId);
              return <li key={`${index}-${test}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-sm sm:px-5">
                <BookOpen className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">{test}</span>
                {template?.executable ? <Button type="button" variant="outline" size="sm" onClick={() => selectTemplate(template.id)}>
                  {words('선택해 실행', 'Select to run')}
                </Button> : <span className="text-xs text-muted-foreground" title={template?.reason ?? undefined}>
                  {template ? words('실행 엔진 미지원', 'Engine unsupported') : words('실행 정의 미연결', 'No linked definition')}
                </span>}
              </li>;
            })}
          </ul> : <p className="p-4 text-sm text-muted-foreground sm:px-5">{words('등록된 항목이 없습니다.', 'No entries in this category.')}</p>}
        </div>
      </section>
    </div> : <div className="space-y-3 p-8 text-center">
      <p className="text-sm">{words('일치하는 카테고리나 항목이 없습니다.', 'No categories or entries match your search.')}</p>
      <Button type="button" variant="outline" size="sm" onClick={clearSearch}>{words('검색 초기화', 'Reset search')}</Button>
    </div>}
  </section>;
}
