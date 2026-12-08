package bio.overture.song.server.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.Set;
import java.util.function.Predicate;
import lombok.NonNull;

/**
 * Removes analysis fields that only users who can edit a study may see.
 *
 * <p>Works on the JSON form of a response, so the same rule covers every shape that contains
 * analyses: a single analysis, a list, a paginated response, or an export payload.
 */
public final class RestrictedAnalysisFields {

  /** Field names hidden from requesters who cannot edit the analysis' study, at any depth. */
  public static final Set<String> FIELD_NAMES = Set.of("submitter_experiment_id");

  private static final String STUDY_ID = "studyId";

  private RestrictedAnalysisFields() {}

  /**
   * Removes {@link #FIELD_NAMES} in place from every object that belongs to a study the requester
   * cannot view restricted fields for.
   *
   * <p>An object belongs to a study when it, or an object containing it, has a `studyId` field.
   * Once an object is hidden, everything inside it stays hidden, even if a nested object names a
   * different study.
   *
   * @param tree JSON response body, modified in place
   * @param canViewStudy whether the requester may see restricted fields for a given studyId
   * @return true if any field was removed
   */
  public static boolean redact(@NonNull JsonNode tree, @NonNull Predicate<String> canViewStudy) {
    return redact(tree, canViewStudy, false);
  }

  private static boolean redact(JsonNode node, Predicate<String> canViewStudy, boolean hidden) {
    boolean removed = false;

    if (node.isObject()) {
      ObjectNode object = (ObjectNode) node;
      JsonNode studyId = object.get(STUDY_ID);
      if (studyId != null && studyId.isTextual()) {
        hidden = hidden || !canViewStudy.test(studyId.asText());
      }
      if (hidden) {
        for (String fieldName : FIELD_NAMES) {
          removed |= object.remove(fieldName) != null;
        }
      }
    }

    for (JsonNode child : node) {
      removed |= redact(child, canViewStudy, hidden);
    }
    return removed;
  }
}
