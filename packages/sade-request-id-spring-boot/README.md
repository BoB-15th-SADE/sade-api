# Request ID 연동: Spring Boot

기존 Gateway와 서비스가 `X-Request-ID`를 동일하게 전달하도록 하는 선택적 라이브러리다. SADE 서버에 설치하는 에이전트가 아니다. OTel·새 Gateway·본문 수집기를 추가하지 않는다. Spring Boot 3.4.13 / Java 17 이상을 기준으로 빌드하고 Spring Boot 4.0.1의 실제 MVC 서비스·WebFlux Gateway에서도 검증했다. Boot 2 및 그 외 버전은 별도 호환성 검증이 필요하다.

## 적용

`mvn clean install`로 JAR를 빌드하고 사내 Maven 저장소에 배포한 뒤 기존 Gateway와 각 서비스에 의존성을 추가한다.

```xml
<dependency>
  <groupId>io.sade</groupId>
  <artifactId>sade-request-id-spring-boot-starter</artifactId>
  <version>0.1.0</version>
</dependency>
```

공개 Maven Central에 게시된 패키지는 아니다. MVC 또는 WebFlux 애플리케이션의 기존 web starter는 유지한다.

```yaml
spring:
  application:
    name: actual-service-name
  reactor:
    context-propagation: auto # WebFlux / WebClient 스레드 전환 시 MDC 복원
sade:
  request-id:
    enabled: true
    log-http: true
    replace-incoming: false # 서비스: Gateway의 기존 ID 보존
```

외부 요청을 받는 **기존 Gateway에서만** `replace-incoming: true`로 설정하면 외부 입력을 새 UUID로 교체한다. 이미 Gateway가 신뢰할 수 있는 ID를 생성하고 있다면 Gateway도 false로 두어 기존 ID를 유지한다. 중간 서비스에서 true를 설정하면 요청 연결이 끊어진다. ID는 1–128자의 영문·숫자·`_.:-`만 허용하며 잘못되거나 중복된 헤더는 새 ID로 교체한다. 응답 헤더에도 같은 ID를 제공한다. 인증·권한 판단에는 사용하지 않는다.

## HTTP 클라이언트와 비동기

- Spring에 등록된 `RestTemplate` Bean과 Boot가 주입한 `RestTemplateBuilder`, `RestClient.Builder`, `WebClient.Builder`로 생성한 클라이언트에 헤더 전달이 추가된다. Bean으로 등록하지 않은 `new RestTemplate()`, `WebClient.create()`, 직접 생성한 SDK·Feign 클라이언트에는 자동 적용되지 않는다. 이 경우 `sadeRequestIdInterceptor`를 해당 클라이언트에 적용하거나 동일 헤더를 직접 전달해야 한다.
- MVC는 수신 요청의 MDC `request_id`를 설정하고 종료 시 이전 MDC를 복원한다. WebFlux는 Reactor Context에 ID를 저장하며 위 automatic propagation 설정과 Micrometer accessor가 앱 로그의 MDC까지 복원한다.
- 기존 `TaskDecorator`가 없으면 RequestIdTaskDecorator를 제공한다. Boot의 기본 executor는 이를 사용한다. 직접 생성한 `ThreadPoolTaskExecutor`에는 `setTaskDecorator(new RequestIdTaskDecorator())`를 적용한다. 기존 decorator가 있다면 `CompositeTaskDecorator`로 합친다. 별도 executor·직접 생성 Thread·독립 subscribe에는 문맥 전달을 따로 적용해야 한다.
- Spring Cloud Gateway WebFlux는 기존 forwarding 요청에 ID 헤더를 전달하고, 실제 라우팅된 URI가 있는 경우 그 host/path를 로그에 기록한다. Gateway가 이 헤더를 제거하거나 다른 값으로 덮어쓰는 설정은 함께 수정해야 한다.

## 기존 Splunk 로그에 포함

`io.sade.requestid.http` 로거가 HTTP 메타데이터를 JSON message로 기록한다. 기존 JSON 로깅 파이프라인을 그대로 사용하면 SADE는 이 로거의 JSON message envelope도 해석한다. 일반 텍스트 인코더를 사용 중이면 기존 수집 경로의 appender에서 이 로거의 message를 JSON 한 줄로 전달하도록 설정한다. 예를 들어 기존 콘솔 수집을 사용하는 경우 `%msg%n` 인코더의 별도 ConsoleAppender를 해당 로거에 연결하고 `additivity="false"`로 중복 출력을 방지한다. 새 로그 파일·별도 Index는 필요하지 않다.

기록 필드는 `timestamp`, `service`, `request_id`, `event_type` (`server`/`client`), `method`, `request_path`, `status`, `request_start`, `request_end`, `duration_ms`, 관측된 `client_ip`/`destination`이다. Gateway에서 라우팅 URI를 관측하면 `upstream_path`도 기록한다. 본문·인증 헤더·쿼리 문자열은 읽거나 저장하지 않는다. MVC 수신 경로는 가능한 경우 라우트 템플릿을 사용한다. 경로 자체에 민감값을 넣는 서비스는 기존 로그 정책으로 경로도 처리해야 한다. 실패·취소 때문에 HTTP 상태가 확정되지 않았다면 성공 상태를 만들지 않는다.

기존 앱 로그의 본문/헤더 관측에 `request_id`와 `service`를 함께 기록하면 같은 서비스의 유일한 HTTP 요청에 연결한다. MDC에 ID를 넣는 것만으로 본문이 수집되지는 않는다. 별도의 업무 body 로깅이 없는 서비스는 body coverage가 없는 상태로 남는다.

## SADE 표시 기준

Collect Now가 수집한 로그를 처리한다. Request ID는 요청 참여 서비스의 그룹 근거다. 송신 로그의 목적지 또는 수신 로그의 명시적 caller/src가 있으면 실제 관측 관계를 우선한다. ID만 같고 src/dest가 없으면 같은 문맥에서 실제 관측된 서비스와 CodeScan의 호출 지점을 대조한다. 유일하게 맞는 후보만 `Inferred From Code + Request ID`로 표시하며 CODE와 LOG를 함께 켰을 때 보인다. 관측되지 않은 서비스·Span·시각·본문은 만들지 않는다.

요청 경계가 없는 로그는 최대 30초의 근접 구간으로 문맥을 나누고, 하나의 근접 구간이 무한히 이어지지 않게 시작 시각 차이가 5분을 넘으면 분리한다. 수집된 request_start/end가 있으면 그 구간을 사용한다. 같은 서비스에서 동일 ID의 수신 관측이 여러 번 나타나면 재시도·중복 수집·ID 재사용을 구분할 수 없으므로 코드 기반 방향 추정을 보류한다. 따라서 Request ID 방식은 Span 타이밍·부모 관계를 갖춘 분산 Trace와 같은 정밀도를 보장하지 않는다.

참고: [Spring Boot 클라이언트 customizer](https://docs.spring.io/spring-boot/3.4/api/java/org/springframework/boot/web/client/RestClientCustomizer.html), [Boot auto-configuration](https://docs.spring.io/spring-boot/3.4/reference/features/developing-auto-configuration.html), [Reactor 문맥 전파](https://docs.spring.io/projectreactor/reactor-core/docs/3.7.x/reference/html/advanced-contextPropagation.html).
