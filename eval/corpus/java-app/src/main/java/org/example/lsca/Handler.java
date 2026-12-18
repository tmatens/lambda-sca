package org.example.lsca;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import java.util.Map;
import org.apache.commons.text.StringSubstitutor;

/** Spike A corpus handler. */
public class Handler implements RequestHandler<Map<String, Object>, String> {
  private static final ObjectMapper MAPPER = new ObjectMapper();

  @Override
  public String handleRequest(Map<String, Object> event, Context context) {
    try {
      String body = MAPPER.writeValueAsString(ImmutableList.copyOf(event.keySet()));
      return new StringSubstitutor(Map.of("body", body)).replace("${body}");
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }
}
