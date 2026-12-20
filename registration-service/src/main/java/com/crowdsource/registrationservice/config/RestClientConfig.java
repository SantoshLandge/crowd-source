package com.crowdsource.registrationservice.config;

import org.springframework.cloud.client.loadbalancer.LoadBalanced;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.web.client.RestClient;

@Configuration
public class RestClientConfig {

    /// Default builder for Spring internals (Eureka, Actuator, etc.)
    @Bean
    @Primary
    public RestClient.Builder restClientBuilder() {
        return RestClient.builder();
    }

    /** Resolves http://<service-id> through Eureka + client side load balancing. Clients must clone() it. */
    @Bean
    @LoadBalanced
    public RestClient.Builder loadBalancedRestClientBuilder(GatewayHeaderPropagationInterceptor gatewayInterceptor) {
        return RestClient.builder().requestInterceptor(gatewayInterceptor);
    }
}
