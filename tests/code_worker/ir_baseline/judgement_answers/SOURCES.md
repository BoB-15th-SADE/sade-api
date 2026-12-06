# 판정용 표본 출처

공통 IR 새 경로를 판정하려고 고른 공개 예제 앱이다. 개발용 표본(`fixtures/ir/`)과 겹치지 않고, 팀이 쓴 적 없는 저장소다.

- 원본 위치: `tests/code_worker/fixtures/ir_judgement/<표본>/`. 저장소 루트 기준 상대 경로를 그대로 둔다.
- 가져온 방법: `git clone --depth 1`(nest·spring-security-samples는 sparse checkout)로 받은 뒤 텍스트 파일만 복사했다. 받은 저장소의 코드나 빌드 도구는 실행하지 않았다.
- 파일을 고치지 않았다. 줄일 때는 파일을 통째로 빼기만 했다(남긴 파일의 줄 번호는 원본과 같다). 줄 끝 문자도 원본 그대로 두도록 `.gitattributes`에 `-text`를 걸었다.
- 뺀 것: 테스트, 프런트엔드 자산, 바이너리, 키 파일, 판정에 쓰지 않는 도메인·저장소 계층 파일.
- 정답: `judgement_answers/<표본>.json`. 표본을 먼저 커밋한 뒤 별도 커밋으로 쓴다(스캔 전, 원본 코드만 보고 작성).

| 표본 | 언어·프레임워크 | 서비스 간 HTTP 호출 |
|---|---|---|
| robot_shop | Node(Express) + Spring Boot + PHP(Symfony) 혼합 | 있음 (Node→Node, Spring→Node, PHP→Node) |
| spring_petclinic_microservices | Spring Boot (MVC, WebFlux, Spring Cloud Gateway) | 있음 (gateway→customers·visits, genai→customers·vets) |
| spring_security_jwt_login | Spring Boot + Spring Security | 없음 |
| nest_auth_jwt | Node.js NestJS | 없음 |
| express_realworld | Node.js Express (TypeScript) | 없음 |
| symfony_demo | PHP Symfony | 없음 |
| laravel_realworld | PHP Laravel | 없음 |
| slim_skeleton | PHP Slim | 없음 |
| piggymetrics (2차) | Spring Boot 2.0 + Spring Cloud (OpenFeign, Eureka, Config, OAuth2) | 있음 (account→auth·statistics, notification→account, account·statistics→auth 사용자 정보, statistics→외부 환율 API) |
| microshop (2차) | Node(NestJS, Express) + PHP(Lumen) (+ Go·C#은 뺐음) | 있음 (Node→PHP, Node→Node, Node→Compose에 없는 이름) |
| devboard (2차) | PHP(Laravel 11) + Node(Express) | 있음 (PHP→Node) |

언어별 서비스 간 HTTP 호출은 robot_shop(Node·PHP·Spring)과 spring_petclinic_microservices(Spring)가 맡는다. Node만으로 된 표본과 PHP만으로 된 표본 중에는 서비스 간 HTTP 호출이 있는 공식·유명 예제를 찾지 못했다. Node→Node(cart→catalogue)와 PHP→Node(ratings→catalogue) 호출은 robot_shop에 있다.

2차(2026-12-06)에는 OpenFeign을 많이 쓰는 Spring Cloud 예제(piggymetrics)와 Node·PHP가 HTTP로 서로 부르는 예제 둘(microshop: Node→PHP, devboard: PHP→Node)을 더했다. 가져온 방법은 1차와 같고, 줄 끝 문자 변환을 피하려고 파일마다 `git cat-file blob HEAD:<경로>`로 원본 바이트를 그대로 꺼냈다.

Node↔PHP 예제는 널리 알려진 것을 찾지 못했다. 찾아본 것: GitHub 저장소 검색("polyglot microservices php", "nodejs php microservice", "laravel express microservices", "nestjs laravel microservices", "node lumen microservices", "express symfony microservices" 등), 웹 검색(polyglot·관측 데모, 워크숍 저장소), 관측 도구 데모(OpenTelemetry demo: PHP quote를 부르는 것은 Rust shipping뿐이라 Node↔PHP 직접 호출이 없다. Apache SkyWalking showcase: PHP 없음. elgris/microservice-app-example: PHP 없음. Honeycomb example-greeting-service: PHP 없음). 별이 적은 개인 저장소 중 OSI 라이선스가 있고 Compose 안에서 HTTP로 직접 부르는 것만 골랐다. 그 밖의 후보(energeX-ai: Lumen·Node가 Redis·DB만 공유, boiar/Microservice-Demo-Architecture: RabbitMQ와 게이트웨이 전달뿐, satya66123/polyglot-enterprise-devops: 직접 HTTP 호출 없음)는 서로 HTTP로 부르지 않아 뺐다.

## robot_shop

- 저장소: https://github.com/instana/robot-shop
- 커밋: `55292e2199f2fb00a165b1f7d3045fe7f8922038`
- 라이선스: Apache-2.0 (`LICENSE` 포함)
- 고른 이유: 여러 언어가 Docker Compose 한 네트워크(`robot-shop`)에서 HTTP로 서로 부르는 널리 쓰이는 데모. Node 3개(cart, catalogue, user), Spring Boot 1개(shipping), PHP Symfony 1개(ratings)가 있다. 주소가 환경변수 기본값(cart), Dockerfile `ENV`(shipping), 컨테이너 파라미터(ratings)로 정해지는 경우가 섞여 있다.
- 남긴 파일(21): `LICENSE`, `docker-compose.yaml`, `cart/package.json`, `cart/server.js`, `catalogue/package.json`, `catalogue/server.js`, `user/package.json`, `user/server.js`, `shipping/pom.xml`, `shipping/Dockerfile`, `shipping/src/main/resources/application.properties`, `shipping/src/main/java/com/instana/robotshop/shipping/{Controller,CartHelper,ShippingServiceApplication}.java`, `ratings/html/composer.json`, `ratings/html/index.php`, `ratings/html/src/Kernel.php`, `ratings/html/src/Controller/{HealthController,RatingsApiController}.php`, `ratings/html/src/Service/{CatalogueService,RatingsService}.php`
- 뺀 것: payment(Python), dispatch(Go), web(nginx·AngularJS), mongo·mysql 초기화, load-gen, K8s·Swarm·OpenShift 배포 파일. 대상 언어가 아니거나 API·호출 판정에 필요 없다.

## spring_petclinic_microservices

- 저장소: https://github.com/spring-petclinic/spring-petclinic-microservices
- 커밋: `4a4bd151f1745913b64218bd1bf60c77b94e4c23`
- 라이선스: Apache-2.0 (`LICENSE` 포함)
- 고른 이유: Spring 커뮤니티의 대표 마이크로서비스 예제. `@LoadBalanced` WebClient·RestClient로 서비스 이름(Eureka 서비스 ID)을 불러 다른 서비스 API에 닿고, Spring Cloud Gateway 전달 규칙, WebFlux 컨트롤러, `*` 와일드카드 경로가 있다. Compose 서비스는 `build` 없이 이미지만 쓴다.
- 남긴 파일(32): `LICENSE`, `docker-compose.yml`, 루트 `pom.xml`, 서비스 5개(api-gateway, customers-service, vets-service, visits-service, genai-service)의 `pom.xml`·`application.yml`·`*Application.java`와 컨트롤러·HTTP 클라이언트 파일(위 파일 목록 참고: `ApiGatewayController`, `FallbackController`, `CustomersServiceClient`, `VisitsServiceClient`, `OwnerResource`, `OwnerRequest`, `PetResource`, `VetResource`, `VisitResource`, `AIBeanConfiguration`, `AIDataProvider`, `VectorStoreController`, `PetclinicChatClient`, `PetclinicTools`)
- 뺀 것: config-server·discovery-server·admin-server(직접 선언한 API 없음), 프런트엔드 정적 자산, DTO·모델·저장소, `vectorstore.json`(큰 데이터 파일), 테스트, Grafana·Prometheus, Helm 차트

## spring_security_jwt_login

- 저장소: https://github.com/spring-projects/spring-security-samples (경로 `servlet/spring-boot/java/jwt/login`)
- 커밋: `e82286b5dba707dca308ea103f046e761aa5613e`
- 라이선스: Apache-2.0. 저장소에 LICENSE 파일이 없어 복사하지 못했다. 근거는 각 Java 파일 머리의 Apache License 2.0 고지(원본 그대로 남아 있음)
- 고른 이유: Spring Security 공식 예제. `anyRequest().authenticated()` + HTTP Basic + JWT 리소스 서버로 모든 API가 인증을 요구한다. 의존성이 `spring-boot-starter-security`가 아니라 `spring-boot-starter-oauth2-resource-server`이고 빌드 파일이 Gradle이다.
- 남긴 파일(8): `build.gradle`, `settings.gradle`, `gradle.properties`, `src/main/resources/application.yml`, `src/main/java/example/{JwtLoginApplication,RestConfig}.java`, `src/main/java/example/web/{HelloController,TokenController}.java` (모두 `servlet/spring-boot/java/jwt/login/` 아래)
- 뺀 것: `app.key`·`app.pub`(키 파일), Gradle wrapper(바이너리 포함), README, 테스트

## nest_auth_jwt

- 저장소: https://github.com/nestjs/nest (경로 `sample/19-auth-jwt`)
- 커밋: `83d65dc57a82d81e640626e235bec280e2c791aa`
- 라이선스: MIT (저장소 루트 `LICENSE` 포함)
- 고른 이유: NestJS 공식 샘플. 전역 가드(`APP_GUARD`)가 모든 API에 JWT를 요구하고 `@Public()` 데코레이터로 예외를 둔다. 인증 판정이 미들웨어가 아니라 전역 가드 + 메타데이터로 정해지는 경우다.
- 남긴 파일(12): `LICENSE`, `sample/19-auth-jwt/package.json`, `sample/19-auth-jwt/src/` 아래 11개 중 `users.service.spec.ts`를 뺀 10개(`main.ts`, `app.module.ts`, `auth/{auth.controller,auth.guard,auth.module,auth.service,constants}.ts`, `auth/decorators/public.decorator.ts`, `users/{users.module,users.service}.ts`)
- 뺀 것: 테스트, tsconfig·nest-cli 설정, 저장소의 다른 샘플과 패키지

## express_realworld

- 저장소: https://github.com/gothinkster/node-express-realworld-example-app
- 커밋: `30b68e1e881462b2f4164ea09ab4c4f5699c7b0b`
- 라이선스: MIT. 저장소에 LICENSE 파일이 없다. 근거는 `package.json`의 `"license": "MIT"`(원본 그대로 남아 있음)
- 고른 이유: RealWorld(Conduit) 공식 목록의 Express 구현. TypeScript, `Router().use('/api', api)` 중첩 마운트, `express-jwt`의 필수(`auth.required`)·선택(`auth.optional`) 인증이 라우트마다 섞여 있다.
- 남긴 파일(9): `package.json`, `src/main.ts`, `src/app/models/http-exception.model.ts`, `src/app/routes/routes.ts`, `src/app/routes/auth/auth.ts`, `src/app/routes/{article/article,auth/auth,profile/profile,tag/tag}.controller.ts`
- 뺀 것: 서비스·매퍼·Prisma 계층, 테스트, e2e, 이미지, Nx 설정

## symfony_demo

- 저장소: https://github.com/symfony/demo
- 커밋: `fe7df848585e029f9385d9c36a7bdbfc0d2e9f2f`
- 라이선스: MIT (`LICENSE` 포함)
- 고른 이유: Symfony 공식 데모. 속성(`#[Route]`) 라우팅, 모든 컨트롤러에 붙는 `/{_locale}` 접두사, 클래스·메서드 단위 `#[IsGranted]`, 여러 메서드 라우트, 보안 로그아웃 라우트 로더, 개발 환경 전용 라우트가 있다.
- 남긴 파일(18): `LICENSE`, `composer.json`, `public/index.php`, `src/Kernel.php`, `config/routes.yaml`, `config/routes/{framework,security,ux_live_component,web_profiler}.yaml`, `config/packages/{security,framework}.yaml`, `config/services.yaml`, `config/bundles.php`, `src/Controller/{BlogController,SecurityController,UserController}.php`, `src/Controller/Admin/BlogController.php`, `src/Entity/User.php`
- 뺀 것: 템플릿, 프런트엔드 자산, 번역, 폼·리포지터리·이벤트 등 나머지 `src`, 데이터, 테스트

## laravel_realworld

- 저장소: https://github.com/f1amy/laravel-realworld-example-app
- 커밋: `c14fb8370b71a42a3a74b8ea936a1f96b2af9d69`
- 라이선스: MIT (`LICENSE` 포함)
- 고른 이유: RealWorld 목록의 Laravel 9 구현. 중첩 `Route::name()->group()`과 `Route::middleware('auth:api')->group()`이 섞여 같은 경로라도 메서드마다 인증이 다르고, `RouteServiceProvider`가 `/api` 접두사를 붙인다. Sanctum·l5-swagger 패키지 라우트도 있다.
- 남긴 파일(12): `LICENSE`, `composer.json`, `docker-compose.yml`, `routes/{api,web}.php`, `app/Providers/{RouteServiceProvider,AuthServiceProvider}.php`, `app/Http/Kernel.php`, `app/Http/Middleware/Authenticate.php`, `config/{auth,l5-swagger,sanctum}.php`
- 뺀 것: 컨트롤러 본문·모델·리소스·요청 클래스(라우트 판정에 필요 없음), 마이그레이션, 테스트, 프런트엔드

## slim_skeleton

- 저장소: https://github.com/slimphp/Slim-Skeleton
- 커밋: `0ef01549870b3234a3a9f602904a39c3ed73f44c`
- 라이선스: MIT (`LICENSE.md` 포함)
- 고른 이유: Slim 4 공식 스켈레톤. `$app->group()` 안의 빈 경로(`''`), 정규식 자리표시자(`{routes:.*}`)를 쓰는 OPTIONS 라우트가 있다.
- 남긴 파일(9): `LICENSE.md`, `composer.json`, `docker-compose.yml`, `public/index.php`, `app/{routes,middleware}.php`, `src/Application/Middleware/SessionMiddleware.php`, `src/Application/Actions/User/{ListUsersAction,ViewUserAction}.php`
- 뺀 것: 설정·의존성 정의, 도메인·저장소 계층, 에러 핸들러, 테스트

## piggymetrics (2차)

- 저장소: https://github.com/sqshq/piggymetrics
- 커밋: `6bb2cf9ddbca980b664d3edbb6ff775d75369278`
- 라이선스: MIT (`LICENCE` 포함, 원본 파일 이름 그대로)
- 고른 이유: 널리 쓰이는 Spring Cloud 마이크로서비스 예제. `@FeignClient` 네 개 중 셋은 `name=`(Eureka 서비스 ID: auth-service, statistics-service, account-service)이고 하나는 `url = "${rates.url}"`(외부 환율 API)이다. Feign 경로에 대상 서비스의 context-path(`/uaa`, `/statistics`, `/accounts`)가 들어 있고, 주소·포트·context-path가 각 서비스가 아니라 config 서버 모듈의 `shared/*.yml`(Spring Cloud Config native)에 있다. OAuth2 리소스 서버, `@PreAuthorize`, `permitAll` 예외가 섞여 있다. Compose는 image만 쓰는 `docker-compose.yml`과 build를 더하는 `docker-compose.dev.yml` 두 개다.
- 남긴 파일(72): `LICENCE`, `docker-compose.yml`, `docker-compose.dev.yml`, 루트 `pom.xml`, `config/src/main/resources/application.yml`과 `config/src/main/resources/shared/*.yml` 9개, 서비스 4개(account-service, auth-service, statistics-service, notification-service)의 `Dockerfile`·`pom.xml`·`bootstrap.yml`·`*Application.java`와 Feign 클라이언트·폴백, 보안 설정, 컨트롤러, 요청 본문 도메인 클래스, Feign을 부르는 서비스 클래스, `CustomUserInfoTokenServices`
- 뺀 것: gateway(Zuul, 직접 선언한 API 없음. 전달 규칙은 `shared/gateway.yml`에 남음), registry(Eureka 서버), monitoring·turbine-stream-service(Hystrix), config 모듈의 Java·pom·Dockerfile(설정 파일만 남김), mongodb 초기화, 저장소(repository)·변환기·메일 서비스, 프런트엔드 정적 자산, 테스트, `.env`(비밀번호 값)

## microshop (2차)

- 저장소: https://github.com/you97ssef/MicroShop
- 커밋: `fce4629bcdfed755712eb6653dfc2f0859526a90`
- 라이선스: MIT (`LICENSE` 포함)
- 고른 이유: Compose 한 네트워크에서 NestJS 게이트웨이(Gatekepper)가 `@nestjs/axios` HttpService로 PHP Lumen(UserVerse), Node Express(PayShip), Go(ProdCat), C#(OrderPro)을 부른다. 주소는 `process.env`이고 값은 Dockerfile이 `.env.docker`를 `.env`로 복사해 정한다(저장소의 `.env`는 localhost). Compose build context가 `/UserVerse/.`처럼 슬래시로 시작하고, OrderPro의 Compose 키가 `orederpro`(오타)라 게이트웨이가 쓰는 이름 `orderpro`와 다르다. 역할별 검증 호출 `GET /${role}`이 PHP 라우트 셋 중 하나로 간다.
- 남긴 파일(42): `LICENSE`, `docker-compose.yml`, Gatekepper의 `package.json`·`Dockerfile`·`.env`·`.env.docker`·`src/` 아래 16개(main, app.module, 컨트롤러 4, 서비스 4, 가드, helpers 5), PayShip의 `package.json`·`Dockerfile`·`run-app.sh`·`index.js`·`routes/api.js`·컨트롤러 3·`middlewares/errorHandler.js`, UserVerse의 `composer.json`·`Dockerfile`·`run-app.sh`·`public/index.php`·`bootstrap/app.php`·`routes/web.php`·`app/Http/Controllers/{Controller,AuthController}.php`·`app/Http/Middleware/Authenticate.php`·`app/Models/User.php`·`app/Providers/AppServiceProvider.php`
- 뺀 것: ProdCat(Go)·OrderPro(C#)·DataVortex(PostgreSQL): 대상 언어가 아니다. PayShip의 Sequelize 모델·마이그레이션·DB 설정(비밀번호 값), UserVerse의 `.env.example`·`.env.docker.production`(APP_KEY·JWT_SECRET 값)·마이그레이션·시더·테스트·`composer.lock`, Gatekepper의 테스트·lint 설정·`package-lock.json`, Postman 컬렉션
- `.env`·`.env.docker`는 이 저장소 `.gitignore`에 걸려 `git add -f`로 넣었다. 값은 포트와 서비스 주소뿐이다(비밀값 없음)

## devboard (2차)

- 저장소: https://github.com/masihghadimi/devboard
- 커밋: `9826c0abca056655060eccb616a78d5a2c88304f`
- 라이선스: MIT (`LICENSE` 포함)
- 고른 이유: Compose 한 네트워크에서 Laravel 11 API가 `Http::` 파사드로 Node Express 알림 서비스의 웹훅(`http://node-service:4000/webhooks/application-status`)을 부른다(PHP→Node). 주소는 `config('services.devboard.node_webhook_url')` → `env('NODE_WEBHOOK_URL', 기본값)`이다. Laravel 11 `bootstrap/app.php`의 `withRouting(api:, health:)`, 사용자 정의 API 키 미들웨어와 `auth:sanctum`이 섞여 있다. 커밋 하나짜리 작은 저장소다(별 0개).
- 남긴 파일(20): `LICENSE`, `docker-compose.yml`, backend-laravel의 `composer.json`·`Dockerfile`·`public/index.php`·`bootstrap/app.php`·`routes/api.php`·`config/{auth,sanctum,services}.php`·`app/Http/Controllers/Controller.php`·`app/Http/Controllers/Api/V1/{ApplicationController,AuthController,JobController}.php`·`app/Http/Middleware/VerifyApiKey.php`, node-service의 `package.json`·`Dockerfile`·`src/index.js`·`src/routes/{health,webhook}.js`
- 뺀 것: backend-django(Python), WordPress 플러그인(Composer 프로젝트가 아닌 PHP), 정적 프런트엔드, 루트·backend-laravel의 `.env.example`(APP_KEY 값), `debug.php`, 모델·이벤트·요청·리소스 클래스, 나머지 config, node-service의 Redis 구독·큐·WebSocket 파일, 테스트, 문서
