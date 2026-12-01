## API 정확도 (메서드와 경로 쌍)

| 저장소 | 정답 | SADE | TP | FP | FN | precision | recall |
|---|---|---|---|---|---|---|---|
| CzzzzzzJ__mdldm-knowledge-kit | 47 | 47 | 47 | 0 | 0 | 100% | 100% |
| Dereje1__smart-recipe-generator | 17 | 17 | 17 | 0 | 0 | 100% | 100% |
| EasyTechInnovate__HookAnalytics | 15 | 15 | 15 | 0 | 0 | 100% | 100% |
| EddieHubCommunity__BioDrop | 55 | 56 | 55 | 1 | 0 | 98% | 100% |
| anhpt-bss__nextjs-tailwind-starter | 42 | 42 | 42 | 0 | 0 | 100% | 100% |
| basir__next-amazona-v2 | 24 | 24 | 24 | 0 | 0 | 100% | 100% |
| corsfix__corsfix | 14 | 14 | 14 | 0 | 0 | 100% | 100% |
| hagopj13__node-express-boilerplate | 13 | 15 | 13 | 2 | 0 | 87% | 100% |
| huanghanzhilian__c-shopping | 47 | 47 | 47 | 0 | 0 | 100% | 100% |
| lujakob__nestjs-realworld | 21 | 23 | 21 | 2 | 0 | 91% | 100% |
| thetataudg__website | 303 | 303 | 303 | 0 | 0 | 100% | 100% |
| thishakyawmh__sello-v.1 | 90 | 90 | 90 | 0 | 0 | 100% | 100% |

FP, FN 목록:
- EddieHubCommunity__BioDrop: FP [('*', '/api/auth/db-adapter')] / FN []
- hagopj13__node-express-boilerplate: FP [('GET', '/v1/docs'), ('OPTIONS', '/{}')] / FN []
- lujakob__nestjs-realworld: FP [('GET', '/docs'), ('GET', '/docs-json')] / FN []

## 표본 API 정확도 (사람이 만든 정답과 비교)

| 저장소 | API | 요청 필드 P/R | 타입 일치 | 필수 일치 | 응답 필드 P/R | 인증 판정/일치/판정 안 함 | 역할 검사 발견 (값 일치) | 소유자 확인 일치 | 민감 필드 P/R | DB P/R |
|---|---|---|---|---|---|---|---|---|---|---|
| CzzzzzzJ__mdldm-knowledge-kit | 5/5 | 100%/43% | 10/10 | 3/9 | 100%/91% | 4/4/1 | 3/3 (3/3) | 5/5 | 100%/80% | 100%/100% |
| Dereje1__smart-recipe-generator | 5/5 | 100%/31% | 2/4 | 0/3 | 100%/32% | 4/4/1 | 0/0 (0/0) | 5/5 | -/0% | 88%/50% |
| EasyTechInnovate__HookAnalytics | 5/5 | 100%/82% | 18/27 | 23/26 | 100%/19% | 4/2/1 | 0/0 (0/0) | 4/5 | 100%/60% | 92%/92% |
| anhpt-bss__nextjs-tailwind-starter | 5/5 | 100%/88% | 26/27 | 15/25 | 100%/29% | 4/4/1 | 0/1 (0/0) | 4/5 | 0%/0% | 100%/78% |
| basir__next-amazona-v2 | 5/5 | 100%/43% | 3/3 | 0/0 | 100%/93% | 4/4/1 | 3/3 (0/0) | 5/5 | 82%/56% | 100%/89% |
| corsfix__corsfix | 5/5 | 100%/50% | 6/6 | 1/5 | 100%/100% | 4/3/1 | 0/0 (0/0) | 4/5 | 100%/50% | 100%/100% |
| hagopj13__node-express-boilerplate | 5/5 | 100%/87% | 13/13 | 3/12 | 60%/63% | 0/0/5 | 2/2 (2/2) | 4/5 | 90%/75% | 75%/82% |
| huanghanzhilian__c-shopping | 5/5 | 93%/76% | 13/13 | 3/10 | 100%/36% | 3/2/2 | 0/2 (0/0) | 5/5 | 100%/67% | 83%/45% |
| lujakob__nestjs-realworld | 5/5 | 100%/71% | 5/5 | 0/1 | 93%/93% | 0/0/5 | 0/0 (0/0) | 5/5 | 33%/67% | 29%/20% |
| thetataudg__website | 5/5 | 90%/78% | 12/18 | 17/18 | 100%/89% | 5/4/0 | 0/1 (0/0) | 5/5 | 100%/30% | 64%/100% |
| thishakyawmh__sello-v.1 | 5/5 | 52%/100% | 9/11 | 5/8 | 100%/94% | 5/4/0 | 0/1 (0/0) | 4/5 | 89%/89% | 100%/92% |

표본에서 틀린 항목:
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('POST', '/api/admin/operations/failures/{}/resolve') ('header', 'host')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('POST', '/api/admin/operations/failures/{}/resolve') ('header', 'x-forwarded-proto')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('POST', '/api/admin/operations/failures/{}/resolve') ('cookie', 'mdldm_session')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('POST', '/api/admin/operations/failures/{}/resolve') ('header', 'x-forwarded-host')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('GET', '/api/orders') ('cookie', 'mdldm_session')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('POST', '/api/admin/setup/launch') ('header', 'host')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('POST', '/api/admin/setup/launch') ('header', 'x-forwarded-proto')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('POST', '/api/admin/setup/launch') ('cookie', 'mdldm_session')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('POST', '/api/admin/setup/launch') ('header', 'x-forwarded-host')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('GET', '/api/admin/agent-context') ('cookie', 'mdldm_session')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('POST', '/api/setup/initialize') ('header', 'host')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('POST', '/api/setup/initialize') ('header', 'x-forwarded-proto')
- CzzzzzzJ__mdldm-knowledge-kit: 필드 빠짐 ('POST', '/api/setup/initialize') ('header', 'x-forwarded-host')
- CzzzzzzJ__mdldm-knowledge-kit: 역할 검사 더 있음 ('POST', '/api/setup/initialize') SADE ['admin']
- CzzzzzzJ__mdldm-knowledge-kit: 민감 빠짐 ('POST', '/api/setup/initialize') setuptoken
- Dereje1__smart-recipe-generator: 필드 빠짐 ('GET', '/api/get-notifications') ('cookie', 'next-auth.session-token')
- Dereje1__smart-recipe-generator: 필드 빠짐 ('PUT', '/api/like-recipe') ('cookie', 'next-auth.session-token')
- Dereje1__smart-recipe-generator: 민감 빠짐 ('PUT', '/api/like-recipe') likedby.name
- Dereje1__smart-recipe-generator: 민감 빠짐 ('PUT', '/api/like-recipe') owner.name
- Dereje1__smart-recipe-generator: 민감 빠짐 ('PUT', '/api/like-recipe') comments.user
- Dereje1__smart-recipe-generator: DB 빠짐 ('PUT', '/api/like-recipe') ('user', 'read')
- Dereje1__smart-recipe-generator: DB 더 있음 ('PUT', '/api/like-recipe') ('recipe', '?')
- Dereje1__smart-recipe-generator: 필드 빠짐 ('*', '/api/auth/{}') ('cookie', 'next-auth.session-token')
- Dereje1__smart-recipe-generator: 필드 빠짐 ('*', '/api/auth/{}') ('cookie', 'next-auth.callback-url')
- Dereje1__smart-recipe-generator: 필드 빠짐 ('*', '/api/auth/{}') ('query', 'error')
- Dereje1__smart-recipe-generator: 필드 빠짐 ('*', '/api/auth/{}') ('cookie', 'next-auth.csrf-token')
- Dereje1__smart-recipe-generator: 필드 빠짐 ('*', '/api/auth/{}') ('query', 'callbackUrl')
- Dereje1__smart-recipe-generator: 민감 빠짐 ('*', '/api/auth/{}') image
- Dereje1__smart-recipe-generator: 민감 빠짐 ('*', '/api/auth/{}') name
- Dereje1__smart-recipe-generator: 민감 빠짐 ('*', '/api/auth/{}') email
- Dereje1__smart-recipe-generator: DB 빠짐 ('*', '/api/auth/{}') ('users', 'write')
- Dereje1__smart-recipe-generator: DB 빠짐 ('*', '/api/auth/{}') ('users', 'read')
- Dereje1__smart-recipe-generator: DB 빠짐 ('*', '/api/auth/{}') ('sessions', 'write')
- Dereje1__smart-recipe-generator: DB 빠짐 ('*', '/api/auth/{}') ('sessions', 'read')
- Dereje1__smart-recipe-generator: DB 빠짐 ('*', '/api/auth/{}') ('accounts', 'write')
- Dereje1__smart-recipe-generator: DB 빠짐 ('*', '/api/auth/{}') ('accounts', 'read')
- Dereje1__smart-recipe-generator: 필드 빠짐 ('PUT', '/api/read-notification') ('cookie', 'next-auth.session-token')
- Dereje1__smart-recipe-generator: 필드 빠짐 ('DELETE', '/api/delete-recipe') ('cookie', 'next-auth.session-token')
- EasyTechInnovate__HookAnalytics: DB 빠짐 ('GET', '/api/events/stream') ('webhookevent', 'read')
- EasyTechInnovate__HookAnalytics: 인증 ('POST', '/api/signin') 정답 none SADE required
- EasyTechInnovate__HookAnalytics: 민감 빠짐 ('POST', '/api/signin') name
- EasyTechInnovate__HookAnalytics: 인증 ('POST', '/api/forgot-password') 정답 none SADE optional
- EasyTechInnovate__HookAnalytics: 소유자 확인 ('GET', '/api/events') 정답 True SADE False
- EasyTechInnovate__HookAnalytics: 필드 빠짐 ('POST', '/api/webhook/{}') ('body', 'comment')
- EasyTechInnovate__HookAnalytics: 필드 빠짐 ('POST', '/api/webhook/{}') ('body', 'ref')
- EasyTechInnovate__HookAnalytics: 필드 빠짐 ('POST', '/api/webhook/{}') ('body', 'review')
- EasyTechInnovate__HookAnalytics: 필드 빠짐 ('POST', '/api/webhook/{}') ('body', 'issue')
- EasyTechInnovate__HookAnalytics: 필드 빠짐 ('POST', '/api/webhook/{}') ('body', 'head_commit')
- EasyTechInnovate__HookAnalytics: 필드 빠짐 ('POST', '/api/webhook/{}') ('body', 'pull_request')
- EasyTechInnovate__HookAnalytics: 민감 빠짐 ('POST', '/api/webhook/{}') token
- EasyTechInnovate__HookAnalytics: DB 더 있음 ('POST', '/api/webhook/{}') ('user', '?')
- anhpt-bss__nextjs-tailwind-starter: DB 빠짐 ('GET', '/api/blogs/{}') ('resource', 'read')
- anhpt-bss__nextjs-tailwind-starter: 필드 빠짐 ('DELETE', '/api/users/{}') ('cookie', 'token')
- anhpt-bss__nextjs-tailwind-starter: 민감 빠짐 ('DELETE', '/api/users/{}') birthday
- anhpt-bss__nextjs-tailwind-starter: 민감 빠짐 ('DELETE', '/api/users/{}') email
- anhpt-bss__nextjs-tailwind-starter: 민감 빠짐 ('DELETE', '/api/users/{}') name
- anhpt-bss__nextjs-tailwind-starter: 민감 빠짐 ('DELETE', '/api/users/{}') phone_number
- anhpt-bss__nextjs-tailwind-starter: 민감 빠짐 ('DELETE', '/api/users/{}') address
- anhpt-bss__nextjs-tailwind-starter: 민감 빠짐 ('DELETE', '/api/users/{}') gender
- anhpt-bss__nextjs-tailwind-starter: 민감 빠짐 ('DELETE', '/api/users/{}') password
- anhpt-bss__nextjs-tailwind-starter: 민감 더 있음 ('DELETE', '/api/users/{}') secret-key
- anhpt-bss__nextjs-tailwind-starter: 필드 빠짐 ('PUT', '/api/file/{}') ('cookie', 'token')
- anhpt-bss__nextjs-tailwind-starter: 소유자 확인 ('PUT', '/api/file/{}') 정답 True SADE False
- anhpt-bss__nextjs-tailwind-starter: 민감 빠짐 ('PUT', '/api/file/{}') token
- anhpt-bss__nextjs-tailwind-starter: 민감 더 있음 ('PUT', '/api/file/{}') secret-key
- anhpt-bss__nextjs-tailwind-starter: DB 빠짐 ('PUT', '/api/file/{}') ('storage', 'read')
- anhpt-bss__nextjs-tailwind-starter: 필드 빠짐 ('DELETE', '/api/admin/blog') ('cookie', 'token')
- anhpt-bss__nextjs-tailwind-starter: 역할 검사 못 찾음 ('DELETE', '/api/admin/blog') 정답 ['isadmin']
- anhpt-bss__nextjs-tailwind-starter: 민감 더 있음 ('DELETE', '/api/admin/blog') secret-key
- anhpt-bss__nextjs-tailwind-starter: 필드 빠짐 ('POST', '/api/blogs') ('cookie', 'token')
- anhpt-bss__nextjs-tailwind-starter: 민감 더 있음 ('POST', '/api/blogs') secret-key
- basir__next-amazona-v2: 필드 빠짐 ('DELETE', '/api/admin/products/{}') ('cookie', 'authjs.session-token')
- basir__next-amazona-v2: 필드 빠짐 ('GET', '/api/orders/{}') ('cookie', 'authjs.session-token')
- basir__next-amazona-v2: 민감 빠짐 ('GET', '/api/orders/{}') country
- basir__next-amazona-v2: 민감 빠짐 ('GET', '/api/orders/{}') city
- basir__next-amazona-v2: 민감 빠짐 ('GET', '/api/orders/{}') postalcode
- basir__next-amazona-v2: 민감 더 있음 ('GET', '/api/orders/{}') shippingaddress
- basir__next-amazona-v2: 필드 빠짐 ('DELETE', '/api/admin/users/{}') ('cookie', 'authjs.session-token')
- basir__next-amazona-v2: 필드 빠짐 ('GET', '/api/admin/orders') ('cookie', 'authjs.session-token')
- basir__next-amazona-v2: 민감 빠짐 ('GET', '/api/admin/orders') name
- basir__next-amazona-v2: 민감 빠짐 ('GET', '/api/admin/orders') country
- basir__next-amazona-v2: 민감 빠짐 ('GET', '/api/admin/orders') city
- basir__next-amazona-v2: 민감 빠짐 ('GET', '/api/admin/orders') postalcode
- basir__next-amazona-v2: 민감 더 있음 ('GET', '/api/admin/orders') shippingaddress
- basir__next-amazona-v2: DB 빠짐 ('GET', '/api/admin/orders') ('user', 'read')
- corsfix__corsfix: 필드 빠짐 ('POST', '/api/api-key') ('cookie', 'authjs.session-token')
- corsfix__corsfix: 필드 빠짐 ('GET', '/api/metrics') ('cookie', 'authjs.session-token')
- corsfix__corsfix: 필드 빠짐 ('DELETE', '/api/applications/{}') ('cookie', 'authjs.session-token')
- corsfix__corsfix: 인증 ('DELETE', '/api/applications/{}') 정답 required SADE optional
- corsfix__corsfix: 소유자 확인 ('DELETE', '/api/applications/{}') 정답 True SADE False
- corsfix__corsfix: 필드 빠짐 ('DELETE', '/api/api-key') ('cookie', 'authjs.session-token')
- corsfix__corsfix: 필드 빠짐 ('POST', '/api/webhook/polar') ('body', 'type')
- corsfix__corsfix: 필드 빠짐 ('POST', '/api/webhook/polar') ('body', 'data')
- corsfix__corsfix: 민감 빠짐 ('POST', '/api/webhook/polar') email
- hagopj13__node-express-boilerplate: 필드 빠짐 ('POST', '/v1/users') ('header', 'authorization')
- hagopj13__node-express-boilerplate: 민감 빠짐 ('POST', '/v1/users') name
- hagopj13__node-express-boilerplate: DB 빠짐 ('POST', '/v1/users') ('user', 'read')
- hagopj13__node-express-boilerplate: DB 더 있음 ('POST', '/v1/users') ('user', '?')
- hagopj13__node-express-boilerplate: 민감 빠짐 ('POST', '/v1/auth/register') tokens
- hagopj13__node-express-boilerplate: 민감 더 있음 ('POST', '/v1/auth/register') token
- hagopj13__node-express-boilerplate: DB 빠짐 ('POST', '/v1/auth/register') ('user', 'read')
- hagopj13__node-express-boilerplate: DB 더 있음 ('POST', '/v1/auth/register') ('user', '?')
- hagopj13__node-express-boilerplate: 필드 빠짐 ('PATCH', '/v1/users/{}') ('header', 'authorization')
- hagopj13__node-express-boilerplate: 소유자 확인 ('PATCH', '/v1/users/{}') 정답 True SADE False
- hagopj13__node-express-boilerplate: 민감 빠짐 ('PATCH', '/v1/users/{}') name
- hagopj13__node-express-boilerplate: DB 더 있음 ('PATCH', '/v1/users/{}') ('user', '?')
- huanghanzhilian__c-shopping: 필드 빠짐 ('DELETE', '/api/category/{}') ('header', 'authorization')
- huanghanzhilian__c-shopping: 역할 검사 못 찾음 ('DELETE', '/api/category/{}') 정답 ['root']
- huanghanzhilian__c-shopping: DB 빠짐 ('DELETE', '/api/category/{}') ('category', 'write')
- huanghanzhilian__c-shopping: DB 빠짐 ('DELETE', '/api/category/{}') ('category', 'read')
- huanghanzhilian__c-shopping: DB 빠짐 ('DELETE', '/api/category/{}') ('product', 'read')
- huanghanzhilian__c-shopping: 필드 빠짐 ('GET', '/api/slider/{}') ('header', 'authorization')
- huanghanzhilian__c-shopping: 인증 ('GET', '/api/slider/{}') 정답 none SADE required
- huanghanzhilian__c-shopping: DB 더 있음 ('GET', '/api/slider/{}') ('user', 'read')
- huanghanzhilian__c-shopping: 필드 빠짐 ('POST', '/api/order') ('header', 'authorization')
- huanghanzhilian__c-shopping: 필드 더 있음 ('POST', '/api/order') ('header', 'userid')
- huanghanzhilian__c-shopping: 민감 빠짐 ('POST', '/api/auth/login') name
- huanghanzhilian__c-shopping: 민감 빠짐 ('POST', '/api/auth/login') token
- huanghanzhilian__c-shopping: DB 빠짐 ('POST', '/api/auth/login') ('user', 'read')
- huanghanzhilian__c-shopping: 필드 빠짐 ('PATCH', '/api/user/{}') ('header', 'authorization')
- huanghanzhilian__c-shopping: 역할 검사 못 찾음 ('PATCH', '/api/user/{}') 정답 ['root']
- huanghanzhilian__c-shopping: DB 빠짐 ('PATCH', '/api/user/{}') ('user', 'write')
- huanghanzhilian__c-shopping: DB 빠짐 ('PATCH', '/api/user/{}') ('user', 'read')
- lujakob__nestjs-realworld: 민감 더 있음 ('GET', '/api/articles/{}') password
- lujakob__nestjs-realworld: 민감 더 있음 ('GET', '/api/articles/{}') email
- lujakob__nestjs-realworld: DB 빠짐 ('GET', '/api/articles/{}') ('articleentity', 'read')
- lujakob__nestjs-realworld: DB 빠짐 ('GET', '/api/articles/{}') ('comment', 'read')
- lujakob__nestjs-realworld: DB 더 있음 ('GET', '/api/articles/{}') ('article', 'read')
- lujakob__nestjs-realworld: 민감 빠짐 ('POST', '/api/users/login') token
- lujakob__nestjs-realworld: DB 빠짐 ('POST', '/api/users/login') ('userentity', 'read')
- lujakob__nestjs-realworld: DB 더 있음 ('POST', '/api/users/login') ('user', 'read')
- lujakob__nestjs-realworld: 필드 빠짐 ('DELETE', '/api/articles/{}/comments/{}') ('header', 'authorization')
- lujakob__nestjs-realworld: 민감 더 있음 ('DELETE', '/api/articles/{}/comments/{}') password
- lujakob__nestjs-realworld: 민감 더 있음 ('DELETE', '/api/articles/{}/comments/{}') email
- lujakob__nestjs-realworld: DB 빠짐 ('DELETE', '/api/articles/{}/comments/{}') ('articleentity', 'read')
- lujakob__nestjs-realworld: DB 빠짐 ('DELETE', '/api/articles/{}/comments/{}') ('userentity', 'read')
- lujakob__nestjs-realworld: DB 빠짐 ('DELETE', '/api/articles/{}/comments/{}') ('articleentity', 'write')
- lujakob__nestjs-realworld: DB 더 있음 ('DELETE', '/api/articles/{}/comments/{}') ('article', 'write')
- lujakob__nestjs-realworld: DB 더 있음 ('DELETE', '/api/articles/{}/comments/{}') ('article', 'read')
- lujakob__nestjs-realworld: 필드 빠짐 ('DELETE', '/api/articles/{}') ('header', 'authorization')
- lujakob__nestjs-realworld: DB 빠짐 ('DELETE', '/api/articles/{}') ('articleentity', 'write')
- lujakob__nestjs-realworld: DB 빠짐 ('DELETE', '/api/articles/{}') ('userentity', 'read')
- lujakob__nestjs-realworld: DB 더 있음 ('DELETE', '/api/articles/{}') ('article', 'write')
- thetataudg__website: 필드 빠짐 ('POST', '/api/donations/intents') ('body', 'amountCents')
- thetataudg__website: 필드 빠짐 ('POST', '/api/donations/intents') ('body', 'amount')
- thetataudg__website: 인증 ('POST', '/api/donations/intents') 정답 optional SADE required
- thetataudg__website: 민감 빠짐 ('POST', '/api/donations/intents') donorname
- thetataudg__website: 민감 빠짐 ('POST', '/api/donations/intents') donoremail
- thetataudg__website: 필드 빠짐 ('POST', '/api/mail/signatures') ('body', 'name')
- thetataudg__website: 필드 빠짐 ('POST', '/api/mail/signatures') ('body', 'includeSeparator')
- thetataudg__website: 필드 빠짐 ('POST', '/api/mail/signatures') ('body', 'html')
- thetataudg__website: DB 더 있음 ('POST', '/api/mail/signatures') ('mailsignature', '?')
- thetataudg__website: DB 더 있음 ('POST', '/api/mail/signatures') ('mailaccount', '?')
- thetataudg__website: DB 더 있음 ('POST', '/api/mail/signatures') ('notification', 'read')
- thetataudg__website: DB 더 있음 ('POST', '/api/mail/signatures') ('notification', 'write')
- thetataudg__website: DB 더 있음 ('POST', '/api/mail/signatures') ('financeevent', 'write')
- thetataudg__website: 역할 검사 못 찾음 ('GET', '/api/admin/app-version') 정답 ['admin', 'regent', 'superadmin', 'vice regent']
- thetataudg__website: 민감 빠짐 ('GET', '/api/admin/app-version') updatedbyname
- thetataudg__website: DB 더 있음 ('GET', '/api/admin/app-version') ('appversionsetting', '?')
- thetataudg__website: 필드 더 있음 ('GET', '/api/committees') ('header', 'x-clerk-auth-reason')
- thetataudg__website: 민감 빠짐 ('GET', '/api/committees') lname
- thetataudg__website: 민감 빠짐 ('GET', '/api/committees') fname
- thetataudg__website: DB 더 있음 ('GET', '/api/committees') ('mailaccount', 'read')
- thetataudg__website: DB 더 있음 ('GET', '/api/committees') ('mailaccount', '?')
- thetataudg__website: DB 더 있음 ('GET', '/api/committees') ('notification', 'read')
- thetataudg__website: DB 더 있음 ('GET', '/api/committees') ('notification', 'write')
- thetataudg__website: DB 더 있음 ('GET', '/api/committees') ('financeevent', 'write')
- thetataudg__website: DB 더 있음 ('GET', '/api/committees') ('mailaccount', 'write')
- thetataudg__website: 필드 더 있음 ('GET', '/api/terminal/state') ('header', 'x-clerk-auth-reason')
- thetataudg__website: 민감 빠짐 ('GET', '/api/terminal/state') authorization
- thetataudg__website: 민감 빠짐 ('GET', '/api/terminal/state') avatarurl
- thetataudg__website: DB 더 있음 ('GET', '/api/terminal/state') ('event', '?')
- thishakyawmh__sello-v.1: 소유자 확인 ('GET', '/api/analytics') 정답 True SADE False
- thishakyawmh__sello-v.1: 필드 더 있음 ('POST', '/api/stores/{}/products') ('body', 'tags')
- thishakyawmh__sello-v.1: 필드 더 있음 ('POST', '/api/stores/{}/products') ('body', 'images')
- thishakyawmh__sello-v.1: 필드 더 있음 ('POST', '/api/stores/{}/products') ('body', 'metaDescription')
- thishakyawmh__sello-v.1: 필드 더 있음 ('POST', '/api/stores/{}/products') ('body', 'metaTitle')
- thishakyawmh__sello-v.1: 필드 더 있음 ('POST', '/api/stores/{}/products') ('body', 'stock')
- thishakyawmh__sello-v.1: 필드 더 있음 ('POST', '/api/stores/{}/products') ('body', 'trackInventory')
- thishakyawmh__sello-v.1: 필드 더 있음 ('POST', '/api/stores/{}/products') ('body', 'compareAtPrice')
- thishakyawmh__sello-v.1: 필드 더 있음 ('POST', '/api/stores/{}/products') ('body', 'variants')
- thishakyawmh__sello-v.1: 필드 더 있음 ('POST', '/api/stores/{}/products') ('body', 'isFeatured')
- thishakyawmh__sello-v.1: 필드 더 있음 ('POST', '/api/stores/{}/products') ('body', 'sku')
- thishakyawmh__sello-v.1: 민감 빠짐 ('GET', '/api/account/orders') customerinfo
- thishakyawmh__sello-v.1: 민감 더 있음 ('GET', '/api/account/orders') street
- thishakyawmh__sello-v.1: DB 빠짐 ('GET', '/api/account/orders') ('store', 'read')
- thishakyawmh__sello-v.1: 인증 ('GET', '/api/admin/users/{}') 정답 required SADE optional
- thishakyawmh__sello-v.1: 역할 검사 못 찾음 ('GET', '/api/admin/users/{}') 정답 ['admin']
