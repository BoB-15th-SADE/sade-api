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


def test_headers_a_route_guard_reads_are_request_fields_of_its_routes():
    files = {
        "src/main.ts": _main(),
        "src/config.ts": "export const HEADER_KEY_TENANT = 'Tenant-Id';\nexport const HEADER_KEY_TRACE = 'X-Trace';\n",
        "src/guards.ts": (
            "import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';\n"
            "import { HEADER_KEY_TENANT, HEADER_KEY_TRACE } from './config';\n"
            "@Injectable()\nexport class TenantGuard implements CanActivate {\n  canActivate(context: ExecutionContext) {\n"
            "    const request = context.switchToHttp().getRequest();\n"
            "    const tenant = request.headers?.[HEADER_KEY_TENANT.toLowerCase()];\n"
            "    const auth = request.headers['authorization'];\n    return Boolean(tenant || auth);\n  }\n}\n"
            "@Injectable()\nexport class TraceGuard implements CanActivate {\n  canActivate(context: ExecutionContext) {\n"
            "    const request = context.switchToHttp().getRequest();\n"
            "    return !!request.header(HEADER_KEY_TRACE);\n  }\n}\n"),
        "src/shop.controller.ts": (
            "import { Controller, Get, UseGuards } from '@nestjs/common';\nimport { TenantGuard } from './guards';\n"
            "@Controller('shop')\nexport class ShopController {\n  @Get('orders')\n  @UseGuards(TenantGuard)\n  orders() { return []; }\n"
            "  @Get('status')\n  status() { return {}; }\n}\n"),
        "src/app.module.ts": (
            "import { Module } from '@nestjs/common';\nimport { APP_GUARD } from '@nestjs/core';\n"
            "import { ShopController } from './shop.controller';\nimport { TraceGuard } from './guards';\n"
            "@Module({ controllers: [ShopController], providers: [{ provide: APP_GUARD, useClass: TraceGuard }] })\n"
            "export class AppModule {}\n"),
    }
    apis = _apis(files)

    def headers(key):
        return [p["name"] for p in apis[key]["fields"]["request"]["parameters"] if p["in"] == "header"]
    # the route guard's own header, not the credential header; the global guard's header belongs to no single API
    assert headers(("GET", "/shop/orders")) == ["tenant-id"]
    assert headers(("GET", "/shop/status")) == []
