"""Count how often each Next.js API shape appears in the cloned repositories (text patterns, approximate).

usage: python -I shapes.py <repos dir> <out.md>
"""
import os
import re
import sys
from pathlib import Path

SKIP = {".git", "node_modules", ".next", "dist", "build", "coverage", ".turbo", "public"}
ROUTE = re.compile(r"(?:^|/)app/(?:.*/)?route\.[cm]?[jt]sx?$")
PAGES = re.compile(r"(?:^|/)pages/api/.+\.[cm]?[jt]sx?$")

SHAPES = [
    # (group, name, applies to: route|server|middleware|config|path, regex)
    ("라우트", "export async function GET/POST", "route", r"export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b"),
    ("라우트", "export const GET = fn(handler) 감싸기", "route", r"export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=\s*[A-Za-z_$][\w$.]*\s*\("),
    ("라우트", "export const GET = async () => …", "route", r"export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=\s*async"),
    ("라우트", "export { handler as GET }", "route", r"export\s*\{[^}]*\bas\s+(?:GET|POST)\b"),
    ("라우트", "export const { GET, POST } = handlers", "route", r"export\s+const\s*\{\s*(?:GET|POST)"),
    ("라우트", "동적 [id]", "path", r"/\[[^.\]]+\]/"),
    ("라우트", "[...slug]", "path", r"/\[\.\.\.[^\]]+\]/"),
    ("라우트", "[[...slug]]", "path", r"/\[\[\.\.\."),
    ("라우트", "라우트 그룹 (group)", "path", r"/\([^)/]+\)/"),
    ("라우트", "비공개 _folder", "path", r"/_[^/]+/"),
    ("라우트", "src/app 배치", "path", r"(?:^|/)src/app/"),
    ("라우트", "Next 15 params: Promise<…>", "route", r"params\s*:\s*Promise<"),
    ("라우트", "await params / await context.params", "route", r"await\s+(?:context\.|ctx\.|props\.)?params\b"),
    ("라우트", "export const dynamic / runtime", "route", r"export\s+const\s+(?:dynamic|runtime|revalidate)\b"),
    ("설정", "basePath (next.config)", "config", r"\bbasePath\s*:"),
    ("설정", "middleware.ts matcher", "middleware", r"\bmatcher\s*:"),
    ("입력", "await req.json() 구조 분해", "route", r"const\s*\{[^}]*\}\s*(?::[^=]+)?=\s*await\s+\w+\.json\(\)"),
    ("입력", "const body = await req.json()", "route", r"const\s+\w+\s*(?::[^=]+)?=\s*(?:\(\s*)?await\s+\w+\.json\(\)"),
    ("입력", "(await req.json()) as T", "route", r"await\s+\w+\.json\(\)\s*\)\s*as\s+\w"),
    ("입력", "zod schema.parse/safeParse(...)", "route", r"\.(?:safeParse|parse|parseAsync|safeParseAsync)\(\s*(?:await\s+\w+\.json\(\)|body|data|json|payload)"),
    ("입력", "req.nextUrl.searchParams.get", "route", r"nextUrl\.searchParams\.get\("),
    ("입력", "new URL(req.url).searchParams", "route", r"new\s+URL\(\s*\w+\.url\s*\)"),
    ("입력", "searchParams 변수(별칭) .get", "route", r"(?:const|let)\s+\w+\s*=\s*\w+\.nextUrl\.searchParams\b"),
    ("입력", "formData()", "route", r"\.formData\(\)"),
    ("입력", "headers() (next/headers)", "route", r"\bheaders\(\)"),
    ("입력", "req.headers.get", "route", r"\w+\.headers\.get\("),
    ("입력", "cookies() (next/headers)", "route", r"\bcookies\(\)"),
    ("입력", "req.cookies.get", "route", r"\w+\.cookies\.get\("),
    ("응답", "NextResponse.json", "route", r"NextResponse\.json\("),
    ("응답", "Response.json", "route", r"(?<![\w.])Response\.json\("),
    ("응답", "new NextResponse / new Response", "route", r"new\s+(?:Next)?Response\("),
    ("응답", "status 401/403", "route", r"status\s*:\s*40[13]\b"),
    ("인증", "getServerSession(authOptions)", "server", r"getServerSession\("),
    ("인증", "Auth.js v5 auth()", "server", r"from\s+['\"](?:@/auth|\.\.?/[\w./]*auth)['\"]"),
    ("인증", "Clerk auth()/currentUser()", "server", r"from\s+['\"]@clerk/nextjs(?:/server)?['\"]"),
    ("인증", "Clerk auth.protect()", "server", r"\.protect\("),
    ("인증", "getToken (next-auth/jwt)", "server", r"getToken\("),
    ("인증", "jwt.verify / jwtVerify", "server", r"jwt\.verify\(|jwtVerify\(|\bverify\(\s*token"),
    ("인증", "middleware next-auth/middleware", "middleware", r"next-auth/middleware"),
    ("인증", "middleware clerkMiddleware", "middleware", r"clerkMiddleware"),
    ("인증", "middleware 경로 조건(pathname)", "middleware", r"pathname"),
    ("인증", "라우트 감싸기 함수 정의(withAuth 등)", "server", r"export\s+(?:const|function)\s+with[A-Z]\w*"),
    ("DB", "await connectDB() 류 도우미", "route", r"await\s+(?:connect\w*|dbConnect|connectToDatabase|connectMongo\w*|db\w*Connect)\(\)"),
    ("DB", "models.X || model(...) 관용구", "server", r"models\??\.\w+\s*(?:\|\||\?\?)|models\[\s*['\"]\w+['\"]\s*\]\s*(?:\|\||\?\?)"),
    ("DB", "mongoose.model(...) 직접", "server", r"\bmodel\s*(?:<[^>]*>)?\(\s*['\"]\w+['\"]"),
    ("DB", "Model.find/findOne/findById", "server", r"\b[A-Z]\w*\.find(?:One|ById)?\("),
    ("DB", "Model.create / save()", "server", r"\b[A-Z]\w*\.create\(|\.save\(\)"),
    ("DB", "updateOne/findByIdAndUpdate/findOneAndUpdate", "server", r"\.(?:updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate)\("),
    ("DB", "deleteOne/findByIdAndDelete", "server", r"\.(?:deleteOne|deleteMany|findByIdAndDelete|findOneAndDelete)\("),
    ("DB", "MongoDB 드라이버 db.collection(...)", "server", r"\.collection\(\s*['\"]"),
    ("인가", "역할 비교 (role/isAdmin/permission)", "server", r"\.(?:role|roles|isAdmin|permissions?)\b[^\n;]{0,40}(?:[!=]==?|includes\()"),
    ("인가", "Clerk has({ role|permission })", "server", r"\bhas\(\s*\{\s*(?:role|permission)"),
    ("인가", "requireRole/requireAdmin 같은 도우미 호출", "route", r"\brequire(?:Role|Admin|Permission)\w*\("),
    ("소유자", "소유자 비교 (doc.userId === session.user.id 등)", "server", r"\.(?:userId|ownerId|owner|createdBy|authorId|author)\b[^\n;]{0,40}[!=]==?[^\n;]{0,60}\b(?:session|user|userId)\b"),
    ("소유자", "소유자 조건 조회 ({ userId: session.user.id })", "server", r"\b(?:userId|ownerId|owner|createdBy|author)\s*:\s*[\w.?]*(?:session|user|userId)\b"),
    ("민감 필드", "Mongoose 스키마의 password 필드", "server", r"\bpassword\s*:\s*[{\[A-Z]"),
    ("민감 필드", "Mongoose 스키마의 token/apiKey/secret 필드", "server", r"\b\w*(?:[tT]oken|[aA]piKey|[sS]ecret)\s*:\s*\{?\s*(?:type\s*:\s*)?String"),
    ("민감 필드", ".select('-password') 류 제외", "server", r"\.select\(\s*['\"][^'\"]*-\w"),
    ("민감 필드", "스키마 select: false", "server", r"\bselect\s*:\s*false"),
    ("민감 필드", "toJSON transform", "server", r"toJSON[^\n]{0,40}transform|set\(\s*['\"]toJSON"),
    ("민감 필드", "문서를 그대로 응답 (NextResponse.json(user) 등)", "route", r"(?:NextResponse|Response)\.json\(\s*(?:user|users|account|profile|member)\s*[,)]"),
]


def files(repo: Path):
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in SKIP]
        for name in filenames:
            if name.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")):
                path = Path(dirpath) / name
                yield path.relative_to(repo).as_posix(), path


def main():
    root, out = Path(sys.argv[1]), Path(sys.argv[2])
    repos = sorted(p for p in root.iterdir() if p.is_dir())
    table = {}
    for repo in repos:
        counts = {name: 0 for _, name, _, _ in SHAPES}
        for rel, path in files(repo):
            try:
                src = path.read_text("utf-8", "replace")
            except OSError:
                continue
            route = bool(ROUTE.search(rel) or PAGES.search(rel))
            middleware = bool(re.search(r"(?:^|/)(?:src/)?(?:middleware|proxy)\.[cm]?[jt]s$", rel))
            config = bool(re.search(r"(?:^|/)next\.config\.", rel))
            for _, name, scope, rx in SHAPES:
                if scope == "path":
                    if route and re.search(rx, "/" + rel):
                        counts[name] += 1
                elif (scope == "route" and route) or (scope == "middleware" and middleware) or \
                        (scope == "config" and config) or (scope == "server" and not rel.endswith((".tsx", ".jsx"))):
                    counts[name] += len(re.findall(rx, src))
        table[repo.name] = counts
    short = [r.split("__", 1)[-1][:14] for r in table]
    lines = ["| 구분 | 형태 | " + " | ".join(short) + " | 합계 | 저장소 수 |",
             "|---|---|" + "---|" * (len(short) + 2)]
    for group, name, _, _ in SHAPES:
        values = [table[r][name] for r in table]
        lines.append(f"| {group} | {name} | " + " | ".join(str(v) for v in values) + f" | {sum(values)} | {sum(1 for v in values if v)} |")
    out.write_text("\n".join(lines) + "\n", "utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
