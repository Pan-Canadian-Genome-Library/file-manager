package bio.overture.song.server.security;

import bio.overture.song.server.controller.AnalysisController;
import bio.overture.song.server.controller.ExportController;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Predicate;
import lombok.NonNull;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.MethodParameter;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.converter.json.AbstractJackson2HttpMessageConverter;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice;

/**
 * Hides {@link RestrictedAnalysisFields#FIELD_NAMES} in analysis and export responses from
 * requesters who can read but not edit the analysis' study.
 *
 * <p>Who may see the fields is decided per study by {@link
 * StudySecurity#canViewRestrictedAnalysisFields}. When security is disabled (no {@link
 * StudySecurity} bean), responses are returned unchanged.
 */
@ControllerAdvice(assignableTypes = {AnalysisController.class, ExportController.class})
public class RestrictedAnalysisFieldsAdvice implements ResponseBodyAdvice<Object> {

  private final ObjectMapper objectMapper;
  private final ObjectProvider<StudySecurity> studySecurityProvider;

  public RestrictedAnalysisFieldsAdvice(
      @NonNull ObjectMapper objectMapper,
      @NonNull ObjectProvider<StudySecurity> studySecurityProvider) {
    this.objectMapper = objectMapper;
    this.studySecurityProvider = studySecurityProvider;
  }

  @Override
  public boolean supports(
      MethodParameter returnType, Class<? extends HttpMessageConverter<?>> converterType) {
    return AbstractJackson2HttpMessageConverter.class.isAssignableFrom(converterType);
  }

  @Override
  public Object beforeBodyWrite(
      Object body,
      MethodParameter returnType,
      MediaType selectedContentType,
      Class<? extends HttpMessageConverter<?>> selectedConverterType,
      ServerHttpRequest request,
      ServerHttpResponse response) {
    StudySecurity studySecurity = studySecurityProvider.getIfAvailable();
    if (body == null || studySecurity == null) {
      return body;
    }

    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    if (authentication != null
        && studySecurity.canViewRestrictedAnalysisFieldsInAllStudies(authentication)) {
      return body;
    }

    JsonNode tree = objectMapper.valueToTree(body);
    boolean removed =
        RestrictedAnalysisFields.redact(tree, canViewStudy(studySecurity, authentication));

    // Only replace the body when something was hidden, so unaffected responses are written exactly
    // as before.
    return removed ? tree : body;
  }

  /**
   * Permission check per study, cached for the response. With no authentication, restricted fields
   * are always hidden.
   */
  private static Predicate<String> canViewStudy(
      StudySecurity studySecurity, Authentication authentication) {
    Map<String, Boolean> decisions = new HashMap<>();
    return studyId ->
        decisions.computeIfAbsent(
            studyId,
            id ->
                authentication != null
                    && studySecurity.canViewRestrictedAnalysisFields(authentication, id));
  }
}
