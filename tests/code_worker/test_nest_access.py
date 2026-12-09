"""NestJS access and route facts: which guards demand a credential, public decorators, MiddlewareConsumer.forRoutes,
global prefix exclusions and the request headers a route guard reads."""

import json

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.node.engine.node_nest import route_matches


def _apis(files):
    files = {"package.json": json.dumps({"name": "shop", "dependencies": {
        "@nestjs/core": "10", "@nestjs/common": "10", "@nestjs/passport": "10", "jsonwebtoken": "9"}}), **files}
    artifacts = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, files), "scan-1")
    return {(api["method"], api["path"]): api for api in artifacts["code_inventory.json"]["apis"]}


def _main(prefix=""):
    return ("import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\n"
            "async function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n"
            f"  {prefix}\n  await app.listen(3000);\n}}\nbootstrap();\n")


def _names(api, key="access"):
    code = api["code"]
    return [item["name"] for item in (code[key] if key == "access" else code[key]["items"])]


READ_ONLY = {
    "src/main.ts": _main(),
    "src/guards.ts": (
        "import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';\n"
        "@Injectable()\nexport class ReadOnlyModeGuard implements CanActivate {\n"
        "  canActivate(context: ExecutionContext): boolean {\n    const req = context.switchToHttp().getRequest();\n"
        "    return req.method === 'GET' || process.env.READ_ONLY !== 'true';\n  }\n}\n"
        "@Injectable()\nexport class SignedInGuard implements CanActivate {\n"
        "  canActivate(context: ExecutionContext): boolean {\n    const req = context.switchToHttp().getRequest();\n"
        "    if (!req.user) throw new UnauthorizedException();\n    return true;\n  }\n}\n"),
    "src/shop.controller.ts": (
        "import { Controller, Get, UseGuards } from '@nestjs/common';\nimport { SignedInGuard } from './guards';\n"
        "@Controller('shop')\nexport class ShopController {\n  @Get('health')\n  health() { return {}; }\n"
        "  @Get('orders')\n  @UseGuards(SignedInGuard)\n  orders() { return []; }\n}\n"),
    "src/app.module.ts": (
        "import { Module } from '@nestjs/common';\nimport { APP_GUARD } from '@nestjs/core';\n"
        "import { ShopController } from './shop.controller';\nimport { ReadOnlyModeGuard } from './guards';\n"
        "@Module({ controllers: [ShopController], providers: [{ provide: APP_GUARD, useClass: ReadOnlyModeGuard }] })\n"
        "export class AppModule {}\n"),
}


def test_a_guard_that_reads_no_credential_is_declared_but_not_access_control():
    apis = _apis(READ_ONLY)
    health = apis[("GET", "/shop/health")]
    # the read-only guard runs on every route but never asks for a credential: it does not make the route "required"
    assert health["code"]["access"] == []
    assert _names(health, "access_declarations") == ["ReadOnlyModeGuard"]
    # a guard that refuses a request without a signed-in user is, whatever its name
    assert _names(apis[("GET", "/shop/orders")]) == ["SignedInGuard"]


OPTION_PUBLIC = {
    "src/main.ts": _main(),
    "src/auth.decorator.ts": (
        "import { SetMetadata } from '@nestjs/common';\nexport const AUTH_ROUTE = 'auth_route';\n"
        "export const ALLOW_DURING_IMPERSONATION = 'allow_during_impersonation';\n"
        "export interface AuthOptions { public?: boolean; admin?: boolean }\n"
        "export const Authenticated = (options: AuthOptions = {}) => SetMetadata(AUTH_ROUTE, options);\n"
        "export const AllowDuringImpersonation = () => SetMetadata(ALLOW_DURING_IMPERSONATION, true);\n"),
    "src/auth.guard.ts": (
        "import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';\n"
        "import { Reflector } from '@nestjs/core';\nimport { AUTH_ROUTE, AuthOptions } from './auth.decorator';\n"
        "@Injectable()\nexport class AuthGuard implements CanActivate {\n  constructor(private reflector: Reflector) {}\n"
        "  canActivate(context: ExecutionContext): boolean {\n"
        "    const options = this.reflector.get<AuthOptions>(AUTH_ROUTE, context.getHandler());\n"
        "    if (options?.public) return true;\n    const req = context.switchToHttp().getRequest();\n"
        "    if (!req.headers.authorization) throw new UnauthorizedException();\n    return true;\n  }\n}\n"),
    "src/auth.controller.ts": (
        "import { Controller, Get, Post } from '@nestjs/common';\n"
        "import { AllowDuringImpersonation, Authenticated } from './auth.decorator';\n"
        "@Controller('auth')\nexport class AuthController {\n"
        "  @Post('login')\n  @Authenticated({ public: true })\n  login() { return {}; }\n"
        "  @Get('me')\n  @Authenticated()\n  me() { return {}; }\n"
        "  @Get('settings')\n  @AllowDuringImpersonation()\n  settings() { return {}; }\n}\n"),
    "src/app.module.ts": (
        "import { Module } from '@nestjs/common';\nimport { APP_GUARD } from '@nestjs/core';\n"
        "import { AuthController } from './auth.controller';\nimport { AuthGuard } from './auth.guard';\n"
        "@Module({ controllers: [AuthController], providers: [{ provide: APP_GUARD, useClass: AuthGuard }] })\n"
        "export class AppModule {}\n"),
}


def test_an_option_form_public_decorator_opens_the_route_for_the_guard_that_reads_it():
    apis = _apis(OPTION_PUBLIC)
    login = apis[("POST", "/auth/login")]["code"]
    assert login["access"] == []
    evidence = login["auth_evidence"]
    assert evidence["mode"] == "anonymous" and evidence["conditions"] == ["credential_branch_skipped"]
    assert [item["name"] for item in evidence["declarations"]] == ["@Authenticated", "AuthGuard"]
    assert evidence["declarations"][0]["source"] == {"file": "src/auth.controller.ts", "line": 6}
    # without { public: true } the global guard demands the credential
    me = apis[("GET", "/auth/me")]["code"]
    assert _names(apis[("GET", "/auth/me")]) == ["AuthGuard"] and "auth_evidence" not in me
    # a metadata key with "allow" in it is not a public route
    assert _names(apis[("GET", "/auth/settings")]) == ["AuthGuard"]


def test_a_public_decorator_the_guard_never_reads_is_not_shown_as_anonymous():
    files = {**OPTION_PUBLIC,
             "src/auth.guard.ts": OPTION_PUBLIC["src/auth.guard.ts"].replace(
                 "    const options = this.reflector.get<AuthOptions>(AUTH_ROUTE, context.getHandler());\n"
                 "    if (options?.public) return true;\n", "").replace(
                 "import { AUTH_ROUTE, AuthOptions } from './auth.decorator';\n", "")}
    login = _apis(files)[("POST", "/auth/login")]["code"]
    assert "auth_evidence" not in login


def test_a_controller_guard_that_reads_the_public_key_is_skipped_on_public_routes():
    files = {
        "src/main.ts": _main(),
        "src/public.ts": ("import { SetMetadata } from '@nestjs/common';\nexport const IS_PUBLIC_KEY = 'isPublic';\n"
                          "export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);\n"),
        "src/jwt.guard.ts": (
            "import { ExecutionContext, Injectable } from '@nestjs/common';\nimport { Reflector } from '@nestjs/core';\n"
            "import { AuthGuard } from '@nestjs/passport';\nimport { IS_PUBLIC_KEY } from './public';\n"
            "@Injectable()\nexport class JwtGuard extends AuthGuard('jwt') {\n  constructor(private reflector: Reflector) { super(); }\n"
            "  canActivate(context: ExecutionContext) {\n"
            "    if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, [context.getHandler(), context.getClass()])) return true;\n"
            "    return super.canActivate(context);\n  }\n}\n"),
        "src/cats.controller.ts": (
            "import { Controller, Get, UseGuards } from '@nestjs/common';\nimport { JwtGuard } from './jwt.guard';\n"
            "import { Public } from './public';\n@Controller('cats')\n@UseGuards(JwtGuard)\nexport class CatsController {\n"
            "  @Get()\n  @Public()\n  list() { return []; }\n  @Get('mine')\n  mine() { return []; }\n}\n"),
        "src/app.module.ts": ("import { Module } from '@nestjs/common';\nimport { CatsController } from './cats.controller';\n"
                              "@Module({ controllers: [CatsController] })\nexport class AppModule {}\n"),
    }
    apis = _apis(files)
    assert apis[("GET", "/cats")]["code"]["access"] == []
    assert apis[("GET", "/cats")]["code"]["auth_evidence"]["mode"] == "anonymous"
    assert _names(apis[("GET", "/cats/mine")]) == ["JwtGuard"]


MIDDLEWARE = {
    "src/main.ts": _main("app.setGlobalPrefix('api');"),
    "src/auth.middleware.ts": (
        "import { HttpException, HttpStatus, Injectable, NestMiddleware } from '@nestjs/common';\n"
        "import * as jwt from 'jsonwebtoken';\n@Injectable()\nexport class AuthMiddleware implements NestMiddleware {\n"
        "  use(req: any, res: any, next: () => void) {\n    const header = req.headers.authorization;\n"
        "    if (!header) throw new HttpException('Not authorized.', HttpStatus.UNAUTHORIZED);\n"
        "    req.user = jwt.verify(header.split(' ')[1], 'secret');\n    next();\n  }\n}\n"
        "@Injectable()\nexport class LogMiddleware implements NestMiddleware {\n"
        "  use(req: any, res: any, next: () => void) { console.log(req.url); next(); }\n}\n"),
    "src/user.controller.ts": (
        "import { Controller, Delete, Get, Post, Put } from '@nestjs/common';\n@Controller()\nexport class UserController {\n"
        "  @Get('user')\n  me() { return {}; }\n  @Put('user')\n  update() { return {}; }\n"
        "  @Post('users/login')\n  login() { return {}; }\n}\n"
        "@Controller('articles')\nexport class ArticleController {\n  @Get(':slug')\n  one() { return {}; }\n"
        "  @Delete(':slug')\n  remove() { return {}; }\n}\n"),
    "src/app.module.ts": (
        "import { MiddlewareConsumer, Module, NestModule, RequestMethod } from '@nestjs/common';\n"
        "import { AuthMiddleware, LogMiddleware } from './auth.middleware';\n"
        "import { ArticleController, UserController } from './user.controller';\n"
        "@Module({ controllers: [UserController, ArticleController] })\nexport class AppModule implements NestModule {\n"
        "  configure(consumer: MiddlewareConsumer) {\n"
        "    consumer.apply(AuthMiddleware).forRoutes({ path: 'user', method: RequestMethod.GET }, { path: 'user', method: RequestMethod.PUT });\n"
        "    consumer.apply(AuthMiddleware).exclude({ path: 'articles/:slug', method: RequestMethod.GET }).forRoutes(ArticleController);\n"
        "    consumer.apply(LogMiddleware).forRoutes('*');\n  }\n}\n"),
}


def test_middleware_bound_with_for_routes_is_access_control_of_the_routes_it_covers():
    apis = _apis(MIDDLEWARE)
    for key in (("GET", "/api/user"), ("PUT", "/api/user"), ("DELETE", "/api/articles/{slug}")):
        assert _names(apis[key]) == ["AuthMiddleware"], key
    # not covered: another path, an excluded route; a logging middleware is declared but is no access control
    assert apis[("POST", "/api/users/login")]["code"]["access"] == []
    assert apis[("GET", "/api/articles/{slug}")]["code"]["access"] == []
    assert _names(apis[("POST", "/api/users/login")], "access_declarations") == ["LogMiddleware"]


def test_global_prefix_exclusions_use_nest_route_patterns():
    files = {
        "src/main.ts": _main("app.setGlobalPrefix('api', { exclude: ['.well-known{/*wildcard}', 'sitemap.xml', 'health/(.*)'] });"),
        "src/app.controller.ts": (
            "import { Controller, Get } from '@nestjs/common';\n"
            "@Controller('.well-known')\nexport class WellKnownController {\n  @Get('oauth-authorization-server')\n  meta() { return {}; }\n}\n"
            "@Controller('sitemap.xml')\nexport class SitemapController {\n  @Get()\n  map() { return ''; }\n}\n"
            "@Controller('health')\nexport class HealthController {\n  @Get('live')\n  live() { return {}; }\n}\n"
            "@Controller('items')\nexport class ItemsController {\n  @Get()\n  all() { return []; }\n}\n"),
        "src/app.module.ts": (
            "import { Module } from '@nestjs/common';\n"
            "import { HealthController, ItemsController, SitemapController, WellKnownController } from './app.controller';\n"
            "@Module({ controllers: [WellKnownController, SitemapController, HealthController, ItemsController] })\n"
            "export class AppModule {}\n"),
    }
    assert set(_apis(files)) == {("GET", "/.well-known/oauth-authorization-server"), ("GET", "/sitemap.xml"),
                                 ("GET", "/health/live"), ("GET", "/api/items")}


def test_route_patterns():
    assert route_matches(".well-known{/*wildcard}", "/.well-known/immich")
    assert route_matches(".well-known{/*wildcard}", "/.well-known")
    assert route_matches("articles/:slug/comments", "articles/:slug/comments")
    assert route_matches("articles/:slug", "/articles/:id")
    assert not route_matches("articles/:slug", "/articles/feed/extra")
    assert route_matches("*", "/anything/at/all") and route_matches("(.*)", "/x")
    assert not route_matches("user", "/users")


def _module(*controllers):
    return ("import { Module } from '@nestjs/common';\n"
            f"import {{ {', '.join(controllers)} }} from './auth.controller';\n"
            f"@Module({{ controllers: [{', '.join(controllers)}] }})\nexport class AppModule {{}}\n")


OAUTH = {
    "src/main.ts": _main(),
    "src/google.strategy.ts": (
        "import { Injectable } from '@nestjs/common';\nimport { PassportStrategy } from '@nestjs/passport';\n"
        "import { Profile, Strategy } from 'passport-google-oauth20';\n"
        "@Injectable()\nexport class GoogleStrategy extends PassportStrategy(Strategy, 'google') {\n"
        "  constructor() { super({ clientID: 'id', clientSecret: 's', callbackURL: '/auth/google/callback' }); }\n"
        "  validate(token: string, refresh: string, profile: Profile) { return profile; }\n}\n"),
    "src/jwt.strategy.ts": (
        "import { Injectable } from '@nestjs/common';\nimport { PassportStrategy } from '@nestjs/passport';\n"
        "import { ExtractJwt, Strategy } from 'passport-jwt';\n"
        "@Injectable()\nexport class JwtStrategy extends PassportStrategy(Strategy, 'jwt') {\n"
        "  constructor() { super({ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(), secretOrKey: 's' }); }\n"
        "  validate(payload: any) { return payload; }\n}\n"),
    "src/auth.controller.ts": (
        "import { Controller, Get, Req, UseGuards } from '@nestjs/common';\nimport { AuthGuard } from '@nestjs/passport';\n"
        "import { OAuthCallbackGuard } from './oauth-callback.guard';\n"
        "@Controller('auth')\nexport class AuthController {\n"
        "  @Get('google')\n  @UseGuards(AuthGuard('google'))\n  start() {}\n"
        "  @Get('google/callback')\n  @UseGuards(AuthGuard('google'))\n  callback(@Req() req) { return req.user; }\n"
        "  @Get('google/return')\n  @UseGuards(OAuthCallbackGuard('google'))\n  back(@Req() req) { return req.user; }\n"
        "  @Get('link-google')\n  @UseGuards(AuthGuard('jwt'), AuthGuard('google'))\n  link() {}\n"
        "  @Get('me')\n  @UseGuards(AuthGuard('jwt'))\n  me(@Req() req) { return req.user; }\n}\n"),
    "src/oauth-callback.guard.ts": (
        "import { mixin, Type } from '@nestjs/common';\nimport { AuthGuard, IAuthGuard } from '@nestjs/passport';\n"
        "export function OAuthCallbackGuard(strategy: string): Type<IAuthGuard> {\n"
        "  class OAuthCallbackGuardMixin extends AuthGuard(strategy) {\n"
        "    handleRequest(error: Error | null, user: any) { return user; }\n  }\n"
        "  return mixin(OAuthCallbackGuardMixin);\n}\n"),
    "src/app.module.ts": _module("AuthController"),
}


def test_an_oauth_sign_in_route_is_reached_without_a_credential():
    apis = _apis(OAUTH)
    for path, guard in (("/auth/google", "AuthGuard"), ("/auth/google/callback", "AuthGuard"),
                        ("/auth/google/return", "OAuthCallbackGuard")):
        code = apis[("GET", path)]["code"]
        # the guard sends the request to Google and back: it asks no credential of its own (as Spring's oauth2Login),
        # also when a guard factory builds it on AuthGuard(strategy) from the strategy it is given
        assert code["access"] == [] and code["auth_evidence"]["mode"] == "anonymous", path
        assert [(d["name"], d["values"]) for d in code["auth_evidence"]["declarations"]] == [(guard, ["google"])], path
        assert _names(apis[("GET", path)], "access_declarations") == [guard], path
    # a JWT guard on the same route still demands a token; the plain JWT route is unchanged
    for path in ("/auth/link-google", "/auth/me"):
        code = apis[("GET", path)]["code"]
        assert _names(apis[("GET", path)]) == ["AuthGuard"] and code["access"][0]["arguments"] == ["jwt"], path
        assert "auth_evidence" not in code or code["auth_evidence"]["mode"] != "anonymous"


def _guarded(guard_class):
    files = {**OAUTH, "src/link.guard.ts": (
        "import { ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';\n"
        "import { AuthGuard } from '@nestjs/passport';\n@Injectable()\n" + guard_class),
        "src/link.controller.ts": (
            "import { Controller, Get, UseGuards } from '@nestjs/common';\nimport { GoogleLinkGuard } from './link.guard';\n"
            "@Controller('auth')\nexport class LinkController {\n"
            "  @UseGuards(GoogleLinkGuard)\n  @Get('link/google')\n  link() {}\n}\n"),
        "src/app.module.ts": (
            "import { Module } from '@nestjs/common';\nimport { AuthController } from './auth.controller';\n"
            "import { LinkController } from './link.controller';\n"
            "@Module({ controllers: [AuthController, LinkController] })\nexport class AppModule {}\n")}
    return _apis(files)[("GET", "/auth/link/google")]


def test_an_oauth_guard_that_checks_the_credential_itself_is_not_a_sign_in_route():
    api = _guarded(
        "export class GoogleLinkGuard extends AuthGuard('google') {\n  canActivate(ctx: ExecutionContext) {\n"
        "    const req = ctx.switchToHttp().getRequest();\n"
        "    if (!req.headers.authorization) throw new UnauthorizedException();\n    return super.canActivate(ctx);\n  }\n}\n")
    code = api["code"]
    assert _names(api) == ["GoogleLinkGuard"] and code["access"][0]["arguments"] == ["google"]
    assert "auth_evidence" not in code or code["auth_evidence"]["mode"] != "anonymous"


def test_an_oauth_guard_refusing_only_in_handle_request_stays_a_sign_in_route():
    api = _guarded(
        "export class GoogleLinkGuard extends AuthGuard('google') {\n"
        "  handleRequest(err: any, user: any) {\n    if (err || !user) throw new UnauthorizedException();\n"
        "    return user;\n  }\n}\n")
    assert api["code"]["access"] == [] and api["code"]["auth_evidence"]["mode"] == "anonymous"


def test_access_names_carry_no_arguments_or_decorator_sign():
    files = {
        "src/main.ts": _main(),
        "src/auth.controller.ts": (
            "import { Controller, Get, SetMetadata, UseGuards } from '@nestjs/common';\n"
            "import { AuthGuard } from '@nestjs/passport';\nimport { RolesGuard } from './roles.guard';\n"
            "export const Roles = (...roles: string[]) => SetMetadata('roles', roles);\n"
            "@Controller('admin')\nexport class AuthController {\n"
            "  @Get()\n  @Roles('admin')\n  @UseGuards(AuthGuard('jwt'), RolesGuard)\n  list() { return []; }\n}\n"),
        "src/roles.guard.ts": (
            "import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';\n"
            "@Injectable()\nexport class RolesGuard implements CanActivate {\n"
            "  canActivate(context: ExecutionContext) {\n    const req = context.switchToHttp().getRequest();\n"
            "    return req.user.roles.includes('admin');\n  }\n}\n"),
        "src/app.module.ts": _module("AuthController"),
    }
    access = _apis(files)[("GET", "/admin")]["code"]["access"]
    # the reader shows "@AuthGuard(jwt)": the name alone, its arguments apart (as Spring's PreAuthorize / hasRole)
    assert {(item["name"], tuple(item["arguments"])) for item in access} == {
        ("Roles", ("admin",)), ("AuthGuard", ("jwt",)), ("RolesGuard", ())}


QUERY = {
    "src/main.ts": _main(),
    "src/article.service.ts": (
        "import { Injectable } from '@nestjs/common';\n@Injectable()\nexport class ArticleService {\n"
        "  async findAll(query): Promise<any[]> {\n    const out = [];\n    if ('tag' in query) out.push(query.tag);\n"
        "    if (query.author) out.push(query.author);\n    const { limit, offset } = query;\n"
        "    return out.slice(offset, limit);\n  }\n}\n"),
    "src/auth.controller.ts": (
        "import { Controller, Get, Query } from '@nestjs/common';\nimport { ArticleService } from './article.service';\n"
        "@Controller('articles')\nexport class ArticleController {\n"
        "  constructor(private readonly articleService: ArticleService) {}\n"
        "  @Get()\n  async findAll(@Query() query) {\n    return this.articleService.findAll(query);\n  }\n"
        "  @Get('feed')\n  async feed(@Query() q) {\n    return [q['page']];\n  }\n"
        "  @Get('raw')\n  async raw(@Query() q) {\n    return fetchAll(q);\n  }\n"
        "  @Get('rows')\n  async rows(@Query() query) {\n"
        "    if (query.hasOwnProperty('tag')) return [];\n    return [1].map((query) => query.id).concat((query as any).sort, query!.size);\n  }\n"
        "  @Get('pass')\n  async pass(@Query() query) {\n    return this.articleService.findAll({ query });\n  }\n}\n"
        "declare function fetchAll(q: any): any[];\n"),
    "src/app.module.ts": (
        "import { Module } from '@nestjs/common';\nimport { ArticleController } from './auth.controller';\n"
        "import { ArticleService } from './article.service';\n"
        "@Module({ controllers: [ArticleController], providers: [ArticleService] })\nexport class AppModule {}\n"),
}


def test_keys_of_an_untyped_query_are_read_where_they_are_used():
    files = {"package.json": json.dumps({"name": "shop", "dependencies": {"@nestjs/core": "10", "@nestjs/common": "10"}}), **QUERY}
    inventory = scan_snapshot(SourceSnapshot("acme/shop", "https://github.com/acme/shop", "a" * 40, None, files),
                              "scan-1")["code_inventory.json"]
    found = {}
    for index, api in enumerate(inventory["apis"]):
        partial = [i for i in inventory["scan"]["issues"]
                   if i["code"] == "PARAMETERS_PARTIAL" and i["at"].startswith(f"/apis/{index}/")]
        found[api["path"]] = (sorted(p["name"] for p in api["fields"]["request"]["parameters"] if p["in"] == "query"),
                              bool(partial))
    # handed to the service: its reads are the query's keys ('tag' in query is a check, not a read)
    assert found["/articles"] == (["author", "limit", "offset", "tag"], False)
    assert found["/articles/feed"] == (["page"], False)
    # handed to a function the scan cannot read: the keys are not all known, and the API says so
    assert found["/articles/raw"] == ([], True)
    # an inner function's own `query` and a method call are not keys; casts still read the key
    assert found["/articles/rows"] == (["size", "sort"], False)
    # passed on inside an object: not followed, so not all keys are known
    assert found["/articles/pass"] == ([], True)


def test_declared_names():
    from sade_code_worker.scan.node.convert import _declared_name
    assert _declared_name("@Roles") == "Roles"
    assert _declared_name("AuthGuard('jwt')") == "AuthGuard"
    assert _declared_name("new AuthGuard()") == "AuthGuard"
    assert _declared_name("passport.authenticate('jwt', { session: false })") == "passport.authenticate"
    assert _declared_name("requireAuth") == "requireAuth"
    # an inline function is not a call: its text stays its name
    for inline in ("async (r, out) => { r.headers.authorization }", "(req, res, next) => next()", "(inline function)"):
        assert _declared_name(inline) == inline
