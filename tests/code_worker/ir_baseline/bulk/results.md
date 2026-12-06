# Bulk off/on comparison

worktree `C:\Users\gayoung\AppData\Local\Temp\claude\s\168966830630\scratchpad\bulk\tree-40016d1` commit `40016d19ac6824edee107525e7ef6b66886b8fe9`. Time: median of 3 fresh-process scans per mode (1 when the base scan takes over 60 s); memory: max peak working set. Δ is each language-on mode against the base (all flags 0).

| repo | category | languages | routes | http edges | service links | diffs by class (N / S / P) | time Δ% N / S / P | mem Δ% N / S / P | base s | runs | pass |
|---|---|---|---|---|---|---|---|---|---|---|---|
| PacktPublishing_Microservices-with-Spring-Boot-and-Spring-Cloud-Third-Edition | spring | spring | 103 | 4 | 0 | 0 / 0 / 0 | 3.2 / 6.1 / 13.8 | 1.1 / 1.2 / 0.9 | 0.705 | 3 | yes |
| ewolff_microservice | spring | spring | 36 | 0 | 0 | 0 / d:unresolved×2, e×2 / 0 | -7.2 / -15.3 / -9.1 | -0.0 / 0.1 / 0.3 | 0.27 | 3 | yes |
| anilallewar_microservices-basics-spring-boot | spring | spring | 172 | 0 | 0 | 0 / 0 / 0 | 1.3 / -4.9 / -3.8 | 0.3 / -0.2 / -0.2 | 0.628 | 3 | yes |
| macrozheng_mall-swarm | spring | spring | 440 | 7 | 0 | 0 / 0 / 0 | 5.2 / -3.7 / 0.0 | 0.1 / -0.0 / 0.1 | 17.306 | 3 | yes |
| microservices-patterns_ftgo-application | spring | express,nestjs,spring | 52 | 5 | 0 | 0 / 0 / 0 | -0.0 / -2.0 / -0.3 | -0.1 / -0.3 / -0.2 | 1.547 | 3 | yes |
| kbastani_spring-cloud-event-sourcing-example | spring | spring | 266 | 2 | 0 | 0 / d:unresolved×3, e×3 / 0 | -0.6 / -0.4 / -2.8 | 0.1 / 0.1 / 0.0 | 1.044 | 3 | yes |
| ihuaylupo_manning-smia | spring | spring | 104 | 2 | 0 | 0 / 0 / 0 | -1.6 / -0.7 / -3.9 | 0.3 / 0.1 / 0.2 | 0.51 | 3 | yes |
| sahat_hackathon-starter | node | express,nestjs | 121 | 49 | 0 | 0 / 0 / 0 | 1.7 / 0.9 / 1.0 | 0.9 / 0.9 / 0.7 | 2.77 | 3 | yes |
| hagopj13_node-express-boilerplate | node | express,nestjs | 15 | 0 | 0 | 0 / 0 / 0 | -0.1 / 2.1 / -0.5 | -0.3 / -0.2 / 0.0 | 0.899 | 3 | yes |
| w3tecch_express-typescript-boilerplate | node | express,nestjs | 0 | 0 | 0 | 0 / 0 / 0 | 4.4 / -0.0 / -1.3 | 0.2 / -0.2 / -0.1 | 0.896 | 3 | yes |
| brocoders_nestjs-boilerplate | node | express,nestjs | 26 | 3 | 0 | 0 / 0 / 0 | 0.2 / 0.9 / 3.6 | 0.1 / 0.1 / 0.1 | 2.532 | 3 | yes |
| juicycleff_ultimate-backend | node | express,nestjs | 12 | 40 | 0 | 0 / 0 / 0 | -1.5 / -2.8 / 0.7 | 0.2 / -0.0 / 0.0 | 11.379 | 3 | yes |
| fastify_demo | node | express,nestjs | 0 | 0 | 0 | 0 / 0 / 0 | -3.7 / -5.1 / -4.0 | -0.7 / -0.3 / -0.6 | 0.4 | 3 | yes |
| shadcn-ui_taxonomy | node | express,nestjs,nextjs | 9 | 4 | 0 | 0 / 0 / 0 | -0.8 / 3.3 / 6.3 | -0.0 / 0.0 / -0.3 | 2.164 | 3 | yes |
| vercel_nextjs-subscription-payments | node | express,nestjs,nextjs | 3 | 3 | 0 | 0 / 0 / 0 | -1.1 / -3.1 / -1.4 | -0.2 / 0.5 / -0.2 | 1.283 | 3 | yes |
| laravelio_laravel.io | php | laravel | 75 | 0 | 0 | 0 / 0 / 0 | -0.7 / 0.1 / -2.2 | -0.1 / -0.1 / -0.2 | 0.388 | 3 | yes |
| koel_koel | php | laravel | 3 | 0 | 0 | 0 / 0 / 0 | -5.1 / -5.8 / -6.0 | 0.1 / 0.0 / 0.1 | 0.385 | 3 | yes |
| BookStackApp_BookStack | php | laravel | 350 | 0 | 0 | 0 / 0 / 0 | 2.6 / 15.2 / 12.1 | -2.7 / -2.8 / -2.6 | 5.834 | 3 | NO |
| wallabag_wallabag | php | - | 0 | 0 | 0 | 0 / 0 / 0 | 3.0 / 0.7 / 0.9 | 0.1 / 0.1 / 0.0 | 0.176 | 3 | yes |
| api-platform_demo | php | express,nestjs,nextjs,symfony | 5 | 0 | 0 | 0 / 0 / 0 | 0.3 / -1.4 / -0.1 | 0.1 / 0.0 / -0.1 | 1.206 | 3 | yes |
| odan_slim4-skeleton | php | slim | 2 | 0 | 0 | 0 / 0 / 0 | -2.3 / -2.6 / 1.7 | 0.5 / 0.7 / 0.2 | 0.1 | 3 | yes |
| gothinkster_slim-php-realworld-example-app | php | - | 0 | 0 | 0 | 0 / 0 / 0 | 3.2 / 6.5 / 3.6 | 0.1 / -0.1 / -0.1 | 0.041 | 3 | yes |
| open-telemetry_opentelemetry-demo | polyglot | express,nestjs,nextjs,slim,spring | 9 | 0 | 0 | 0 / 0 / 0 | -4.7 / -0.6 / 0.1 | -0.2 / -0.0 / 0.2 | 2.78 | 3 | yes |
| aws-containers_retail-store-sample-app | polyglot | express,nestjs,spring | 103 | 4 | 0 | 0 / 0 / 0 | -0.3 / 1.9 / 1.2 | -0.2 / 0.1 / -0.1 | 2.814 | 3 | yes |
| apache_skywalking-showcase | polyglot | express,nestjs,spring | 13 | 4 | 0 | 0 / 0 / 0 | 2.2 / 0.9 / -1.9 | 0.1 / -0.3 / -0.1 | 1.157 | 3 | yes |
| honeycombio_example-greeting-service | polyglot | express,nestjs,spring | 12 | 8 | 0 | 0 / 0 / 0 | 0.4 / -1.4 / -3.5 | 0.3 / 0.0 / 0.2 | 1.045 | 3 | yes |
| dockersamples_atsea-sample-shop-app | polyglot | spring | 21 | 0 | 0 | 0 / 0 / 0 | -3.7 / -0.3 / 0.2 | -0.1 / 0.0 / -0.1 | 0.346 | 3 | yes |
| dockersamples_example-voting-app | polyglot | express,nestjs | 1 | 0 | 0 | 0 / 0 / 0 | 0.3 / 1.1 / 2.4 | -0.1 / -0.2 / -0.0 | 2.336 | 3 | yes |
| GoogleCloudPlatform_bank-of-anthos | polyglot | spring | 33 | 0 | 0 | 0 / 0 / 0 | -0.3 / 3.0 / 7.6 | -0.2 / 0.2 / 0.1 | 0.442 | 3 | yes |
| nashtech-garage_yas | polyglot | spring | 401 | 60 | 55 | 0 / 0 / 0 | -0.0 / -3.7 / -5.0 | -0.2 / -0.2 / -0.2 | 18.539 | 3 | yes |

## Classes

- S d:unresolved: 5
- S e: 5

## UNEXPECTED

none

## Failures

none

## Max Δ per language

- NODE: time (5.2, 'macrozheng_mall-swarm'), memory (1.1, 'PacktPublishing_Microservices-with-Spring-Boot-and-Spring-Cloud-Third-Edition')
- SPRING: time (15.2, 'BookStackApp_BookStack'), memory (1.2, 'PacktPublishing_Microservices-with-Spring-Boot-and-Spring-Cloud-Third-Edition')
- PHP: time (13.8, 'PacktPublishing_Microservices-with-Spring-Boot-and-Spring-Cloud-Third-Edition'), memory (0.9, 'PacktPublishing_Microservices-with-Spring-Boot-and-Spring-Cloud-Third-Edition')

## Pass: 29/30

- BookStackApp_BookStack
