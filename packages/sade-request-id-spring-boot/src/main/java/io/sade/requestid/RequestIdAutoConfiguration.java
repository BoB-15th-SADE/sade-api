package io.sade.requestid;

import io.micrometer.context.ContextRegistry;
import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.*;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.core.task.TaskDecorator;
import org.springframework.http.client.ClientHttpRequestInterceptor;

@AutoConfiguration
@ConditionalOnProperty(prefix = "sade.request-id", name = "enabled", matchIfMissing = true)
public class RequestIdAutoConfiguration {
    @Bean RequestLog sadeRequestLog(Environment env) {
        return new RequestLog(env.getProperty("sade.request-id.service-name", env.getProperty("spring.application.name", "application")),
                              env.getProperty("sade.request-id.log-http", Boolean.class, true));
    }
    @Bean @ConditionalOnMissingBean(TaskDecorator.class)
    TaskDecorator sadeRequestIdTaskDecorator() { return new RequestIdTaskDecorator(); }

    @Bean
    AutoCloseable sadeRequestIdContextAccessor() {
        ContextRegistry registry = ContextRegistry.getInstance();
        boolean exists = registry.getThreadLocalAccessors().stream().anyMatch(a -> RequestIds.KEY.equals(a.key()));
        if (!exists) registry.registerThreadLocalAccessor(RequestIds.KEY, () -> MDC.get(RequestIds.KEY),
            id -> MDC.put(RequestIds.KEY, id), () -> MDC.remove(RequestIds.KEY));
        return () -> { if (!exists) registry.removeThreadLocalAccessor(RequestIds.KEY); };
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.web.client.RestClient")
    static class BlockingClients {
        @Bean ClientHttpRequestInterceptor sadeRequestIdInterceptor(RequestLog log) {
            return (request, body, execution) -> {
                String id = RequestIds.current();
                if (id == null) return execution.execute(request, body);
                request.getHeaders().set(RequestIds.HEADER, id);
                double start = RequestLog.now();
                Integer status = null;
                try {
                    var response = execution.execute(request, body);
                    status = response.getStatusCode().value();
                    return response;
                } finally {
                    log.write(id, "client", request.getMethod().name(), request.getURI().getRawPath(), status, start, null, request.getURI());
                }
            };
        }
        @Bean static BeanPostProcessor sadeBlockingClientPropagation(@Qualifier("sadeRequestIdInterceptor") ObjectProvider<ClientHttpRequestInterceptor> sadeRequestIdInterceptor) {
            return new BeanPostProcessor() {
                @Override public Object postProcessAfterInitialization(Object bean, String name) {
                    if (bean instanceof org.springframework.web.client.RestTemplate template) {
                        var interceptor = sadeRequestIdInterceptor.getObject();
                        if (!template.getInterceptors().contains(interceptor)) template.getInterceptors().add(interceptor);
                    } else if (bean instanceof org.springframework.web.client.RestClient.Builder builder) {
                        builder.requestInterceptor(sadeRequestIdInterceptor.getObject());
                    } else if (bean.getClass().getName().equals("org.springframework.boot.web.client.RestTemplateBuilder") ||
                               bean.getClass().getName().equals("org.springframework.boot.restclient.RestTemplateBuilder")) {
                        try {
                            return bean.getClass().getMethod("additionalInterceptors", ClientHttpRequestInterceptor[].class)
                                .invoke(bean, (Object) new ClientHttpRequestInterceptor[]{sadeRequestIdInterceptor.getObject()});
                        } catch (ReflectiveOperationException failure) {
                            throw new IllegalStateException("Unsupported RestTemplateBuilder customization API", failure);
                        }
                    }
                    return bean;
                }
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "org.springframework.web.servlet.DispatcherServlet")
    static class ServletServer {
        @Bean ServletRequestIdFilter sadeRequestIdFilter(RequestLog log, Environment env) {
            return new ServletRequestIdFilter(log, env.getProperty("sade.request-id.replace-incoming", Boolean.class, false));
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.web.reactive.function.client.WebClient")
    static class ReactiveClients {
        @Bean static BeanPostProcessor sadeReactiveClientPropagation(ObjectProvider<RequestLog> logs) {
            return new BeanPostProcessor() {
                @Override public Object postProcessAfterInitialization(Object bean, String name) {
                    if (bean instanceof org.springframework.web.reactive.function.client.WebClient.Builder builder) {
                        var log = logs.getObject();
                        builder.filter((request, next) -> {
                String threadId = RequestIds.current();
                return reactor.core.publisher.Mono.deferContextual(context -> {
                    String id = RequestIds.valid(context.getOrDefault(RequestIds.KEY, threadId));
                    if (id == null) return next.exchange(request);
                    var outgoing = org.springframework.web.reactive.function.client.ClientRequest.from(request).headers(h -> h.set(RequestIds.HEADER, id)).build();
                    double start = RequestLog.now();
                    return next.exchange(outgoing).doOnNext(response -> log.write(id, "client", request.method().name(),
                        request.url().getRawPath(), response.statusCode().value(), start, null, request.url()));
                });
                        });
                    }
                    return bean;
                }
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
    @ConditionalOnClass(name = "org.springframework.web.server.WebFilter")
    static class ReactiveServer {
        @Bean ReactiveRequestIdFilter sadeReactiveRequestIdFilter(RequestLog log, Environment env) {
            return new ReactiveRequestIdFilter(log, env.getProperty("sade.request-id.replace-incoming", Boolean.class, false));
        }
    }
}
