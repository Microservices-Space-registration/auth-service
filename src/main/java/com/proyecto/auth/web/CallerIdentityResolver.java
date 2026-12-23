package com.proyecto.auth.web;

import com.proyecto.auth.domain.Role;
import com.proyecto.auth.service.CallerIdentity;
import com.proyecto.auth.service.UnauthenticatedException;
import java.util.List;
import java.util.UUID;
import org.springframework.core.MethodParameter;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.support.WebDataBinderFactory;
import org.springframework.web.context.request.NativeWebRequest;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.method.support.ModelAndViewContainer;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Entrega al controlador la identidad que pone el gateway (RN-AUTH-10). Como argumento, se resuelve antes que el
 * cuerpo y los parámetros que le siguen: sin identidad válida la respuesta es 401 aunque lo demás también esté mal.
 */
@Component
public class CallerIdentityResolver implements HandlerMethodArgumentResolver, WebMvcConfigurer {

    static final String USER_ID = "X-User-Id";
    static final String USER_ROLE = "X-User-Role";

    @Override
    public boolean supportsParameter(MethodParameter parameter) {
        return parameter.getParameterType() == CallerIdentity.class;
    }

    @Override
    public CallerIdentity resolveArgument(MethodParameter parameter, ModelAndViewContainer mavContainer,
                                          NativeWebRequest request, WebDataBinderFactory binderFactory) {
        String id = request.getHeader(USER_ID);
        String role = request.getHeader(USER_ROLE);
        if (id == null || role == null) {
            throw new UnauthenticatedException();
        }
        try {
            return new CallerIdentity(UUID.fromString(id), Role.valueOf(role));
        } catch (IllegalArgumentException e) {
            throw new UnauthenticatedException();
        }
    }

    @Override
    public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
        resolvers.add(this);
    }
}
