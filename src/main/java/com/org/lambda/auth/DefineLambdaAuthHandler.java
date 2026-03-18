package com.org.lambda.auth;


import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import com.amazonaws.services.lambda.runtime.events.CognitoUserPoolDefineAuthChallengeEvent;


public class DefineLambdaAuthHandler implements RequestHandler<CognitoUserPoolDefineAuthChallengeEvent, CognitoUserPoolDefineAuthChallengeEvent> {

    @Override
    public CognitoUserPoolDefineAuthChallengeEvent handleRequest(CognitoUserPoolDefineAuthChallengeEvent event, Context context) {

        var response = event.getResponse();
        var session = event.getRequest().getSession();

        boolean answeredCorrectly = false;
        int failedAttempts = 0;

        if (session != null && session.length > 0) {
            for (var challenge : session) {
                if (Boolean.TRUE.equals(challenge.getChallengeResult())) {
                    answeredCorrectly = true;
                    break; // once correct, stop checking
                } else if (Boolean.FALSE.equals(challenge.getChallengeResult())) {
                    failedAttempts++;
                }
            }
        }

        if (answeredCorrectly) {
            response.setIssueTokens(true);
            response.setFailAuthentication(false);

        } else if (failedAttempts >= 3) {
            response.setIssueTokens(false);
            response.setFailAuthentication(true);

        } else {
            response.setChallengeName("CUSTOM_CHALLENGE");
            response.setIssueTokens(false);
            response.setFailAuthentication(false);
        }

        context.getLogger().log("DefineAuthChallenge: failedAttempts=" + failedAttempts + ", success=" + answeredCorrectly + "\n");

        return event;
    }
}
