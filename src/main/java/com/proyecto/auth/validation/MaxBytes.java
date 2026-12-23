package com.proyecto.auth.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;
import java.lang.annotation.Documented;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.lang.annotation.ElementType;

/** BCrypt solo usa los primeros 72 bytes: 72 caracteres con tildes pueden pasarse (RN-AUTH-02). */
@Documented
@Constraint(validatedBy = MaxBytesValidator.class)
@Target({ElementType.FIELD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT})
@Retention(RetentionPolicy.RUNTIME)
public @interface MaxBytes {
    int value();
    String message() default "no puede superar {value} bytes en UTF-8";
    Class<?>[] groups() default {};
    Class<? extends Payload>[] payload() default {};
}
