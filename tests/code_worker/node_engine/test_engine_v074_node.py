"""QA 2026-10-20 Node.js findings (N2-01 ... N2-23, C2-05): synthetic sources in temporary folders only.

Every scan is exported and validated (export_services + complete_spec + openapi_spec_validator).
"""
import json
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sade_code_worker.scan.node.engine.node_adapter import NodeAdapter  # noqa: E402
from cli_helpers.export import export_services  # noqa: E402
from cli_helpers.complete import complete_spec  # noqa: E402
from openapi_spec_validator import validate  # noqa: E402


class Repo(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name).resolve() / 'repo'
        self.repo.mkdir()

    def write(self, rel, source):
        f = self.repo / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(textwrap.dedent(source).lstrip('\n'), encoding='utf-8')

    def pkg(self, deps, rel='package.json', name=None, **extra):
        data = {'dependencies': {d: '*' for d in deps}, **extra}
        if name: data['name'] = name
        self.write(rel, json.dumps(data))

    def scan(self):
        report = NodeAdapter(self.repo).scan()
        errors = [d for d in report['diagnostics'] if d['code'].startswith('ANALYSIS_')] + \
                 [d for o in report['operations'] for d in o['diagnostics'] if d['code'].startswith('ANALYSIS_')]
        self.assertEqual(errors, [])
        for spec in export_services(report).values():
            validate(spec)
            validate(complete_spec(spec))
        return report


def keys(report):
    return {(o['method'], o['path']) for o in report['operations']}


def ops(report):
    return {(o['method'], o['path']): o for o in report['operations']}


def codes(report):
    return {d['code'] for d in report['diagnostics']}


def diag(report, code):
    return [d for d in report['diagnostics'] if d['code'] == code]


class OtherFrameworks(Repo):                      # N2-01, N2-02, N2-12
    def test_any_typed_fastify_plugin_in_mixed_package_is_not_express(self):
        self.pkg(['express', 'fastify', '@fastify/express'])
        self.write('src/server.ts', """
            import Fastify from 'fastify';
            import legacy from './legacy';
            import orders from './plugins/orders';
            const server = Fastify();
            server.use('/legacy', legacy);
            server.register(orders, { prefix: '/orders' });
        """)
        self.write('src/plugins/orders.ts', """
            export default async function orders(app: any, opts: any) {
              app.get('/', async (request: any, reply: any) => reply.send([]));
              app.post('/:id/cancel', async (request: any, reply: any) => reply.code(202).send({}));
            }
        """)
        self.write('src/legacy.ts', """
            import { Router } from 'express';
            const router = Router();
            router.get('/status', (req, res) => res.json({ ok: true }));
            export default router;
        """)
        r = self.scan()
        self.assertEqual(keys(r), {('GET', '/status')})
        self.assertNotIn('APP_BINDING_ASSUMED', {d['code'] for o in r['operations'] for d in o['diagnostics']})
        self.assertEqual(r['coverage']['status'], 'incomplete')

    def test_untyped_receiver_in_mixed_package_is_reported_not_guessed(self):
        self.pkg(['express', 'fastify'])
        self.write('src/server.js', "const fastify = require('fastify')();\n")
        self.write('src/routes/users.js', """
            module.exports = function register(app) {
              app.get('/users', (req, res) => res.json([]));
            };
        """)
        r = self.scan()
        self.assertEqual(r['operations'], [])
        self.assertEqual([d['file'] for d in diag(r, 'ROUTE_RECEIVER_FRAMEWORK_UNKNOWN')], ['src/routes/users.js'])
        self.assertEqual(r['coverage']['status'], 'incomplete')

    def test_untyped_receiver_in_express_package_still_assumed(self):
        self.pkg(['express'])
        self.write('src/routes/users.js', """
            module.exports = function register(app) {
              app.get('/users', (req, res) => res.json([]));
            };
        """)
        self.assertEqual(keys(self.scan()), {('GET', '/users')})

    def test_fastify_cli_project_without_fastify_import(self):
        self.pkg(['fastify', 'fastify-cli', 'fastify-plugin', '@fastify/autoload'])
        self.write('app.js', """
            const AutoLoad = require('@fastify/autoload');
            module.exports = async function (fastify, opts) { fastify.register(AutoLoad, { dir: 'routes' }); };
        """)
        self.write('routes/users/index.js', """
            module.exports = async function (app, opts) {
              app.get('/', async () => []);
              app.post('/', async (request, reply) => reply.code(201).send({}));
            };
        """)
        r = self.scan()
        self.assertEqual(r['operations'], [])
        self.assertEqual({d['framework'] for d in diag(r, 'FRAMEWORK_NOT_MODELLED')}, {'Fastify'})
        self.assertEqual(r['coverage']['status'], 'incomplete')

    def test_dependency_only_framework_is_reported(self):
        self.pkg(['fastify'])
        self.write('plugins/root.js', "module.exports = async function (app, opts) { app.get('/', async () => ({})); };\n")
        r = self.scan()
        self.assertEqual(r['operations'], [])
        self.assertEqual([d['file'] for d in diag(r, 'FRAMEWORK_NOT_MODELLED')], ['package.json'])

    def test_hono_sub_path_and_koa_router_packages(self):
        self.pkg(['hono', '@hono/node-server', 'koa', 'koa-tree-router'])
        self.write('src/edge.ts', """
            import { Hono } from 'hono/tiny';
            const app = new Hono().basePath('/api');
            app.get('/users/:id', (c) => c.json({}));
        """)
        self.write('src/k.js', """
            const Router = require('koa-tree-router');
            const router = new Router();
            router.get('/items/:id', (ctx) => { ctx.body = {}; });
        """)
        r = self.scan()
        self.assertEqual(r['operations'], [])
        self.assertEqual({d['framework'] for d in diag(r, 'FRAMEWORK_NOT_MODELLED')}, {'Hono', 'Koa'})

    def test_nest_on_fastify_adapter_is_not_a_fastify_gap(self):
        self.pkg(['@nestjs/common', '@nestjs/core', '@nestjs/platform-fastify', 'fastify', '@fastify/multipart'])
        self.write('src/main.ts', """
            import { NestFactory } from '@nestjs/core';
            import { FastifyAdapter } from '@nestjs/platform-fastify';
            import multipart from '@fastify/multipart';
            import { AppModule } from './app.module';
            async function bootstrap() {
              const app = await NestFactory.create(AppModule, new FastifyAdapter());
              await app.register(multipart);
            }
            bootstrap();
        """)
        self.write('src/app.module.ts', """
            import { Module } from '@nestjs/common';
            import { FilesController } from './files.controller';
            @Module({ controllers: [FilesController] })
            export class AppModule {}
        """)
        self.write('src/files.controller.ts', """
            import { Controller, Get, Res } from '@nestjs/common';
            import { FastifyReply } from 'fastify';
            @Controller('files')
            export class FilesController {
              @Get() list() { return []; }
              @Get('raw') raw(@Res() reply: FastifyReply) { reply.status(200).send({}); }
            }
        """)
        r = self.scan()
        self.assertEqual(keys(r), {('GET', '/files'), ('GET', '/files/raw')})
        self.assertNotIn('FRAMEWORK_NOT_MODELLED', codes(r))
        self.assertEqual(r['coverage']['status'], 'not-runtime-verified')


class NextJs(Repo):                                # N2-03, N2-04, N2-14, N2-15, N2-22
    SESSION = """
        export const withSession = (handler) => async (req, res) => {
          if (!req.cookies.sid) return res.status(401).json({ error: 'login' });
          return handler(req, res);
        };
    """
    SWITCH = """
        import { withSession } from '{up}lib/with-session';
        async function handler(req, res) {
          const { query: { id }, method } = req;
          switch (method) {
            case 'GET': return res.status(200).json({ id });
            case 'DELETE': return res.status(204).end();
            default:
              res.setHeader('Allow', ['GET', 'DELETE']);
              return res.status(405).end();
          }
        }
        export default withSession(handler);
    """

    def test_page_extensions(self):
        self.pkg(['next'])
        self.write('next.config.mjs', "export default { basePath: '/app', pageExtensions: ['page.tsx', 'api.ts'] };\n")
        self.write('pages/api/helper.ts', "export default function helper(req, res) { res.json({}); }\n")
        self.write('pages/api/login.api.ts', """
            export default function login(req, res) {
              if (req.method !== 'POST') return res.status(405).end();
              res.status(200).json({ token: 't' });
            }
        """)
        self.assertEqual(keys(self.scan()), {('POST', '/app/api/login')})

    def test_dynamic_page_extensions_are_reported(self):
        self.pkg(['next'])
        self.write('next.config.js', "const exts = require('./exts');\nmodule.exports = { pageExtensions: exts };\n")
        self.write('pages/api/ping.ts', "export default function ping(req, res) { res.json({}); }\n")
        r = self.scan()
        self.assertEqual(keys(r), {('*', '/api/ping')})
        self.assertIn('NEXT_PAGE_EXTENSIONS_DYNAMIC', codes(r))

    def test_wrapped_pages_handler_keeps_method_dispatch(self):
        self.pkg(['next'])
        self.write('lib/with-session.js', self.SESSION)
        self.write('pages/api/users/[id].js', self.SWITCH.replace('{up}', '../../../'))
        self.write('pages/api/ping.js', """
            import { withSession } from '../../lib/with-session';
            export default withSession(async (req, res) => {
              if (req.method === 'POST') return res.status(201).json({ created: true });
              res.status(200).json({ pong: true });
            });
        """)
        r = self.scan()
        o = ops(r)
        self.assertEqual(set(o), {('GET', '/api/users/{id}'), ('DELETE', '/api/users/{id}'), ('GET', '/api/ping'), ('POST', '/api/ping')})
        get = o[('GET', '/api/users/{id}')]
        self.assertEqual(sorted(get['responses']), ['200', '401'])
        self.assertEqual(get['responses']['401'][0]['reachability'], 'possible')
        self.assertEqual([(p['in'], p['name']) for p in get['parameters']], [('path', 'id')])
        self.assertEqual(get['security_requirements'], ['cookieAuth'])
        self.assertEqual(r['security_schemes'][get['service']]['cookieAuth']['name'], 'sid')
        self.assertEqual(sorted(o[('DELETE', '/api/users/{id}')]['responses']), ['204', '401'])

    def test_app_route_wrapper_credentials(self):
        self.pkg(['next'])
        self.write('lib/with-auth.ts', """
            export function withAuth(fn) {
              return async (req: Request) => {
                if (!req.headers.get('authorization')) return new Response('no', { status: 401 });
                return fn(req);
              };
            }
        """)
        self.write('app/api/w1/route.ts', """
            import { withAuth } from '../../../lib/with-auth';
            export const GET = withAuth(async (req) => Response.json({ w1: true }));
        """)
        r = self.scan()
        op = ops(r)[('GET', '/api/w1')]
        self.assertEqual(sorted(op['responses']), ['200', '401'])
        self.assertEqual(op['security_requirements'], ['bearerAuth'])
        self.assertTrue(op['access']['authentication_declared'])
        self.assertEqual(op['operation_name'], 'getW1')

    def test_middleware_matcher(self):
        self.pkg(['next'])
        self.write('src/middleware.ts', """
            import { NextResponse } from 'next/server';
            export function middleware(req) {
              if (!req.cookies.get('session')) return NextResponse.json({ error: 'unauth' }, { status: 401 });
              return NextResponse.next();
            }
            export const config = { matcher: ['/api/orders/:path*'] };
        """)
        self.write('src/app/api/orders/[id]/route.ts', "export async function GET() { return Response.json({}); }\n")
        self.write('src/app/api/stats/route.ts', "export async function GET() { return Response.json({}); }\n")
        o = ops(self.scan())
        orders = o[('GET', '/api/orders/{id}')]
        self.assertEqual(sorted(orders['responses']), ['200', '401'])
        self.assertEqual(orders['security_requirements'], ['cookieAuth'])
        self.assertEqual(sorted(o[('GET', '/api/stats')]['responses']), ['200'])
        self.assertNotIn('security_requirements', o[('GET', '/api/stats')])

    def test_regex_group_matcher_is_applied_and_unreadable_matcher_is_reported(self):
        self.pkg(['next'])
        middleware = """
            import { NextResponse } from 'next/server';
            export function middleware(req) {
              if (!req.cookies.get('s')) return NextResponse.json({}, { status: 401 });
            }
            export const config = { matcher: [MATCHER] };
        """
        self.write('middleware.ts', middleware.replace('MATCHER', "'/((?!api/public|_next/static|favicon.ico).*)'"))
        self.write('app/api/a/route.ts', "export async function GET() { return Response.json({}); }\n")
        self.write('app/api/public/b/route.ts', "export async function GET() { return Response.json({}); }\n")
        r = self.scan()
        self.assertEqual(sorted(ops(r)[('GET', '/api/a')]['responses']), ['200', '401'])
        self.assertEqual(sorted(ops(r)[('GET', '/api/public/b')]['responses']), ['200'])
        self.assertNotIn('NEXT_MIDDLEWARE_MATCHER_DYNAMIC', codes(r))
        self.write('middleware.ts', middleware.replace('MATCHER', "'/api{/:x}'"))
        r = self.scan()
        self.assertEqual(sorted(ops(r)[('GET', '/api/a')]['responses']), ['200'])
        self.assertIn('NEXT_MIDDLEWARE_MATCHER_DYNAMIC', codes(r))


class ExpressModules(Repo):                        # N2-05, N2-07, N2-08
    def test_cjs_export_variants(self):
        self.pkg(['express'])
        self.write('src/app.js', """
            const express = require('express');
            const app = express();
            const { router: cRouter } = require('./c');
            const d = require('./d').default;
            app.use('/c', cRouter);
            app.use('/d', d);
            module.exports = app;
        """)
        self.write('src/c.js', """
            const express = require('express');
            exports.router = express.Router();
            exports.router.get('/three', (req, res) => res.json({}));
        """)
        self.write('src/d.js', """
            const { Router } = require('express');
            const r = Router();
            r.get('/four', (req, res) => res.json({}));
            module.exports = { default: r };
        """)
        r = self.scan()
        self.assertEqual(keys(r), {('GET', '/c/three'), ('GET', '/d/four')})
        self.assertNotIn('ROUTER_MOUNT_NOT_FOUND', {d['code'] for o in r['operations'] for d in o['diagnostics']})

    def test_create_require_and_shared_factory_service(self):
        self.write('package.json', '{"name": "root", "private": true, "workspaces": ["apps/*", "packages/*"]}')
        self.pkg(['express'], 'packages/kit/package.json', name='@corp/kit', main='src/index.js')
        self.write('packages/kit/src/index.js', """
            const express = require('express');
            function createService(name, mount) {
              const app = express();
              app.get('/healthz', (req, res) => res.json({ service: name }));
              mount(app);
              return app;
            }
            module.exports = { createService };
        """)
        self.pkg(['express', '@corp/kit'], 'apps/billing/package.json', name='billing', type='module')
        self.write('apps/billing/src/index.mjs', """
            import { createRequire } from 'node:module';
            import invoices from './invoices.mjs';
            const require = createRequire(import.meta.url);
            const { createService } = require('@corp/kit');
            createService('billing', (a) => { a.use('/invoices', invoices); }).listen(4000);
        """)
        self.write('apps/billing/src/invoices.mjs', """
            import { Router } from 'express';
            const r = Router();
            r.post('/:id/pay', (req, res) => res.status(202).json({}));
            export default r;
        """)
        self.pkg(['express', '@corp/kit'], 'apps/gateway/package.json', name='gateway')
        self.write('apps/gateway/src/index.js', """
            const { createService } = require('@corp/kit');
            createService('gateway', (a) => { a.get('/me', (req, res) => res.json({})); }).listen(3000);
        """)
        r = self.scan()
        self.assertEqual({(o['service'], o['method'], o['path']) for o in r['operations']},
                         {('billing', 'GET', '/healthz'), ('billing', 'POST', '/invoices/{id}/pay'),
                          ('gateway', 'GET', '/healthz'), ('gateway', 'GET', '/me')})


class NestDecorators(Repo):                        # N2-06, N2-09, N2-16, N2-18 (@Redirect), N2-21
    def nest_pkg(self):
        self.pkg(['@nestjs/common', '@nestjs/core', '@nestjs/swagger', 'rxjs'])

    def test_request_mapping_direct_and_composed(self):
        self.nest_pkg()
        self.write('src/http.ts', """
            import { applyDecorators, RequestMapping, RequestMethod } from '@nestjs/common';
            export const Route = (method: RequestMethod, path: string) => applyDecorators(RequestMapping({ method, path }));
        """)
        self.write('src/r.controller.ts', """
            import { Controller, RequestMapping, RequestMethod, Get, Redirect } from '@nestjs/common';
            import { Route } from './http';
            @Controller('reports')
            export class ReportsController {
              @Route(RequestMethod.PUT, ':id') replace() { return { ok: true }; }
              @RequestMapping({ path: 'x', method: RequestMethod.PATCH }) patch() { return {}; }
              @Get('docs') @Redirect('https://docs.example.com', 301) docs() {}
            }
        """)
        o = ops(self.scan())
        self.assertEqual(set(o), {('PUT', '/reports/{id}'), ('PATCH', '/reports/x'), ('GET', '/reports/docs')})
        self.assertIn('NEST_COMPOSED_DECORATOR', {d['code'] for d in o[('PUT', '/reports/{id}')]['diagnostics']})
        self.assertEqual(sorted(o[('GET', '/reports/docs')]['responses']), ['301'])

    def test_home_grown_decorators_are_not_nest(self):
        self.pkg(['express', 'reflect-metadata'])
        self.write('src/core/decorators.ts', """
            export function Controller(prefix: string): ClassDecorator { return (t) => Reflect.defineMetadata('prefix', prefix, t); }
            function route(method: string) { return (path = ''): MethodDecorator => (t, k) => {}; }
            export const Get = route('get');
        """)
        self.write('src/user.controller.ts', """
            import { Controller, Get } from './core/decorators';
            @Controller('/users')
            export class UserController { @Get('/') list(req, res) { res.json([]); } }
        """)
        self.write('src/main.ts', """
            import express from 'express';
            const app = express();
            app.get('/ping', (req, res) => res.send('pong'));
        """)
        r = self.scan()
        self.assertEqual(keys(r), {('GET', '/ping')})
        self.assertEqual([d['file'] for d in diag(r, 'DECORATOR_ROUTES_NOT_MODELLED')], ['src/user.controller.ts'])
        self.assertEqual(r['coverage']['status'], 'incomplete')

    def test_local_reexport_of_nest_decorator_is_still_nest(self):
        self.nest_pkg()
        self.write('src/common.ts', "export { Controller, Get } from '@nestjs/common';\n")
        self.write('src/a.controller.ts', """
            import { Controller, Get } from './common';
            @Controller('a')
            export class AController { @Get() list() { return []; } }
        """)
        self.assertEqual(keys(self.scan()), {('GET', '/a')})

    def test_global_transform_interceptor_wraps_responses(self):
        self.nest_pkg()
        self.write('src/transform.interceptor.ts', """
            import { CallHandler, ExecutionContext, Injectable, NestInterceptor } from '@nestjs/common';
            import { map } from 'rxjs';
            @Injectable()
            export class TransformInterceptor implements NestInterceptor {
              intercept(context: ExecutionContext, next: CallHandler) {
                return next.handle().pipe(map((data) => ({ success: true, data })));
              }
            }
        """)
        self.write('src/logging.interceptor.ts', """
            import { Injectable } from '@nestjs/common';
            @Injectable()
            export class LoggingInterceptor { intercept(c, next) { return next.handle(); } }
        """)
        self.write('src/main.ts', """
            import { NestFactory } from '@nestjs/core';
            import { TransformInterceptor } from './transform.interceptor';
            import { LoggingInterceptor } from './logging.interceptor';
            import { AppModule } from './app.module';
            async function bootstrap() {
              const app = await NestFactory.create(AppModule);
              app.useGlobalInterceptors(new TransformInterceptor(), new LoggingInterceptor());
            }
            bootstrap();
        """)
        self.write('src/app.module.ts', """
            import { Module } from '@nestjs/common';
            import { UsersController } from './users.controller';
            @Module({ controllers: [UsersController] })
            export class AppModule {}
        """)
        self.write('src/users.controller.ts', """
            import { Controller, Get } from '@nestjs/common';
            class User { id: number; }
            @Controller('users')
            export class UsersController { @Get() all(): User[] { return []; } }
        """)
        r = self.scan()
        schema = ops(r)[('GET', '/users')]['responses']['200'][0]['schema']
        self.assertEqual(sorted(schema['properties']), ['data', 'success'])
        self.assertEqual(schema['properties']['success']['type'], 'boolean')
        self.assertEqual(schema['properties']['data']['type'], 'array')
        self.assertEqual([d['interceptors'] for d in diag(r, 'RESPONSE_INTERCEPTOR')], [['new LoggingInterceptor()']])

    def test_documented_error_type(self):
        self.nest_pkg()
        self.write('src/a.controller.ts', """
            import { Controller, Get, Param, NotFoundException } from '@nestjs/common';
            import { ApiNotFoundResponse } from '@nestjs/swagger';
            class ErrorDto { code: string; }
            @Controller('a')
            export class AController {
              @Get(':id') @ApiNotFoundResponse({ type: ErrorDto, description: 'none' })
              one(@Param('id') id: string) { if (!id) throw new NotFoundException(); return {}; }
            }
        """)
        r = self.scan()
        item = ops(r)[('GET', '/a/{id}')]['responses']['404'][0]
        self.assertEqual(item['schema'], {'$ref': '#/components/schemas/ErrorDto'})
        self.assertEqual(item['documented_description'], 'none')

    def test_nullable_property_keeps_null(self):          # N2-18
        self.pkg(['@nestjs/common', '@nestjs/swagger', 'class-validator'])
        self.write('src/a.controller.ts', """
            import { Controller, Post, Body } from '@nestjs/common';
            import { ApiProperty } from '@nestjs/swagger';
            import { IsOptional, IsString } from 'class-validator';
            class Dto { @ApiProperty({ required: false, nullable: true }) @IsOptional() @IsString() bio?: string | null; }
            @Controller('a')
            export class AController { @Post() create(@Body() dto: Dto) { return {}; } }
        """)
        r = self.scan()
        self.assertEqual(r['components']['Dto']['properties']['bio']['type'], ['string', 'null'])


class AutoLoading(Repo):                           # N2-11
    def test_static_folder_listing_gives_prefixes(self):
        self.pkg(['express'])
        self.write('src/app.js', """
            const express = require('express');
            const app = express();
            app.use('/v1', require('./routes'));
        """)
        self.write('src/routes/index.js', """
            const fs = require('fs');
            const path = require('path');
            const router = require('express').Router();
            fs.readdirSync(__dirname)
              .filter((f) => f !== 'index.js' && f.endsWith('.js'))
              .forEach((f) => { router.use('/' + path.basename(f, '.js'), require(path.join(__dirname, f))); });
            module.exports = router;
        """)
        for name in ('books', 'authors'):
            self.write(f'src/routes/{name}.js', """
                const router = require('express').Router();
                router.get('/', (req, res) => res.json([]));
                module.exports = router;
            """)
        r = self.scan()
        self.assertEqual(keys(r), {('GET', '/v1/books'), ('GET', '/v1/authors')})
        self.assertIn('ROUTE_AUTOLOAD_RESOLVED', codes(r))
        self.assertNotIn('DYNAMIC_ROUTE_LOADING', codes(r))
        self.assertEqual(r['coverage']['status'], 'not-runtime-verified')

    def test_typescript_folder_is_not_listed_and_coverage_incomplete(self):
        self.pkg(['express'])
        self.write('src/app.ts', """
            import express from 'express';
            import fs from 'fs';
            import path from 'path';
            const app = express();
            fs.readdirSync(path.join(__dirname, 'routes')).forEach((file) => {
              app.use('/' + file.replace('.js', ''), require('./routes/' + file));
            });
        """)
        self.write('src/routes/a.ts', """
            import { Router } from 'express';
            const r = Router();
            r.get('/', (req, res) => res.json([]));
            module.exports = r;
        """)
        r = self.scan()
        self.assertEqual(keys(r), {('GET', '/')})
        self.assertIn('DYNAMIC_ROUTE_LOADING', codes(r))
        self.assertEqual(r['coverage']['status'], 'incomplete')


class ExpressDetails(Repo):                        # N2-10, N2-13, N2-17, N2-18, N2-19, N2-20, N2-22, N2-23
    def test_express5_optional_group_inside_segment(self):
        self.pkg(['express'])
        self.write('app.js', """
            const app = require('express')();
            app.get('/download/:file{.:ext}', (req, res) => res.json({}));
            app.get('/items{/:id}', (req, res) => res.json({}));
        """)
        self.assertEqual(keys(self.scan()), {('GET', '/download/{file}.{ext}'), ('GET', '/download/{file}'),
                                             ('GET', '/items/{id}'), ('GET', '/items')})

    def test_spread_middleware_list_from_another_file(self):
        self.pkg(['express', 'passport'])
        self.write('src/auth.js', """
            const passport = require('passport');
            const jwtAuth = passport.authenticate('jwt', { session: false });
            const hasPermission = (...perms) => (req, res, next) => {
              if (!perms.every((p) => req.user.perms.includes(p))) return res.status(403).json({});
              next();
            };
            module.exports = { guards: { admin: [jwtAuth, hasPermission('admin:read')] } };
        """)
        self.write('src/app.js', """
            const express = require('express');
            const { guards } = require('./auth');
            const app = express();
            app.get('/admin/report', ...guards.admin, (req, res) => res.json({}));
        """)
        op = ops(self.scan())[('GET', '/admin/report')]
        self.assertEqual(op['access']['requirements'], ['admin:read'])
        self.assertEqual([w['name'] for w in op['access']['wrappers']], ['jwtAuth', "hasPermission('admin:read')"])
        self.assertEqual(sorted(op['responses']), ['200', '401', '403'])
        self.assertEqual(op['security_requirements'], ['bearerAuth'])

    def test_celebrate_errors_handler(self):
        self.pkg(['express', 'celebrate'])
        self.write('app.js', """
            const express = require('express');
            const { celebrate, Joi, Segments, errors } = require('celebrate');
            const app = express();
            app.post('/signup', celebrate({ [Segments.BODY]: Joi.object({ email: Joi.string().required() }) }), (req, res) => res.status(201).json({}));
            app.get('/plain', (req, res) => res.json({}));
            app.use(errors());
        """)
        o = ops(self.scan())
        self.assertEqual(sorted(o[('POST', '/signup')]['responses']), ['201', '400'])
        self.assertEqual(sorted(o[('GET', '/plain')]['responses']), ['200'])
        self.assertFalse(o[('POST', '/signup')]['request_bodies']['application/json'].get('x-sade-unknown'))

    def test_request_defaults_nested_destructuring_and_casts(self):
        self.pkg(['express'])
        self.write('src/app.ts', """
            import express, { Request, Response } from 'express';
            const app = express();
            type Q = { sort?: 'asc' | 'desc' };
            app.get('/products', (req: Request<{}, any, any, Q>, res: Response) => {
              const { sort = 'asc' } = req.query;
              const tags = req.query.tags as string[] | undefined;
              res.json({ sort, tags });
            });
            app.post('/events', (req, res) => {
              const { type, payload: { id, attrs = {} } = {} } = req.body;
              res.status(202).json({ id });
            });
            app.get('/orders/:id(\\\\d+)', (req, res) => res.json({ id: Number(req.params.id) }));
        """)
        o = ops(self.scan())
        params = {p['name']: p['schema'] for p in o[('GET', '/products')]['parameters']}
        self.assertEqual(params['sort']['default'], 'asc')
        self.assertEqual(params['sort']['enum'], ['asc', 'desc'])
        self.assertEqual(params['tags']['type'], 'array')
        payload = o[('POST', '/events')]['request_bodies']['application/json']['properties']['payload']
        self.assertEqual(sorted(payload['properties']), ['attrs', 'id'])
        self.assertEqual(o[('GET', '/orders/{id}')]['parameters'][0]['schema']['type'], 'integer')

    def test_regex_spa_fallback(self):
        self.pkg(['express'])
        self.write('server.js', """
            const app = require('express')();
            app.get('/healthz', (req, res) => res.send('ok'));
            app.get(/.*/, (req, res) => res.sendFile(__dirname + '/public/index.html'));
        """)
        r = self.scan()
        self.assertEqual(keys(r), {('GET', '/healthz')})
        self.assertIn('SPA_FALLBACK_ROUTE', codes(r))
        self.assertEqual(r['coverage']['status'], 'not-runtime-verified')

    def test_swagger_jsdoc_parameters_and_responses(self):
        self.pkg(['express', 'swagger-jsdoc'])
        self.write('orders.js', """
            const router = require('express').Router();
            /**
             * @openapi
             * /orders/{id}:
             *   get:
             *     summary: One order
             *     parameters:
             *       - in: query
             *         name: status
             *         schema: { type: string, enum: [NEW, PAID] }
             *     responses:
             *       200: { description: ok }
             *       404: { description: missing }
             */
            router.get('/:id', (req, res) => res.json({}));
            /**
             * @openapi
             * /orders/legacy:
             *   get:
             *     summary: removed
             */
            module.exports = router;
        """)
        self.write('app.js', "const app = require('express')();\napp.use('/orders', require('./orders'));\n")
        r = self.scan()
        self.assertEqual(keys(r), {('GET', '/orders/{id}')})
        op = ops(r)[('GET', '/orders/{id}')]
        self.assertEqual({p['name']: p['schema'].get('enum') for p in op['parameters']}, {'id': None, 'status': ['NEW', 'PAID']})
        self.assertEqual(op['responses']['404'][0]['documented_description'], 'missing')

    def test_multer_single_file_required_when_dereferenced(self):
        self.pkg(['express', 'multer'])
        self.write('app.js', """
            const multer = require('multer');
            const upload = multer({ dest: 'u/' });
            const app = require('express')();
            app.post('/avatar', upload.single('avatar'), (req, res) => res.status(201).json({ f: req.file.filename }));
            app.post('/maybe', upload.single('doc'), (req, res) => res.json({ f: req.file ? 1 : 0 }));
        """)
        o = ops(self.scan())
        self.assertEqual(o[('POST', '/avatar')]['request_bodies']['multipart/form-data'].get('required'), ['avatar'])
        self.assertIsNone(o[('POST', '/maybe')]['request_bodies']['multipart/form-data'].get('required'))


class ParseErrors(Repo):                           # C2-05
    def test_syntax_error_is_reported(self):
        self.pkg(['express'])
        self.write('server.js', "const app = require('express')();\napp.get('/ok', (req, res) => res.json({}));\napp.use('/b', require('./broken'));\n")
        self.write('broken.js', "const router = require('express').Router();\nrouter.get('/lost', (req, res) => { res.json({ x: 1 } );\nmodule.exports = router;\n")
        r = self.scan()
        self.assertEqual([(d['file'], d['message']) for d in diag(r, 'NODE_PARSE_ERROR')],
                         [('broken.js', 'Syntax errors in this file; affected declarations may be missing.')])


if __name__ == '__main__':
    unittest.main()
