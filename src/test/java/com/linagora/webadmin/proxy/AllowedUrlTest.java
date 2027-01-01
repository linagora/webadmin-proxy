/********************************************************************
 *  Webadmin Proxy                                                   *
 *                                                                   *
 *  Copyright (C) 2025 Linagora                                      *
 *                                                                   *
 *  This program is free software: you can redistribute it and/or   *
 *  modify it under the terms of the GNU Affero General Public       *
 *  License as published by the Free Software Foundation, either     *
 *  version 3 of the License, or (at your option) any later version. *
 *                                                                   *
 *  https://www.gnu.org/licenses/agpl-3.0.en.html                   *
 ********************************************************************/

package com.linagora.webadmin.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.linagora.webadmin.proxy.UrlPatternRestriction.Operator;

class AllowedUrlTest {

    // --- Path decoding: RFC 3986, '+' is not a space ---

    @Test
    void plusInPathShouldBeCapturedLiterally() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/users/{user}");
        assertThat(rule.match("GET", "/users/a+b@mine.example"))
            .contains(Map.of("user", "a+b@mine.example"));
    }

    @Test
    void encodedPlusInPathShouldBeCapturedAsPlus() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/users/{user}");
        assertThat(rule.match("GET", "/users/a%2Bb@mine.example"))
            .contains(Map.of("user", "a+b@mine.example"));
    }

    @Test
    void encodedSpaceInPathShouldBeCapturedAsSpace() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/users/{user}");
        assertThat(rule.match("GET", "/users/a%20b@mine.example"))
            .contains(Map.of("user", "a b@mine.example"));
    }

    @Test
    void templateVariableShouldMatchASegmentHoldingAnEncodedSlash() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/forwards/{base}/targets/{destination}");
        assertThat(rule.match("PUT", "/forwards/a@mine.example/targets/x%2F@ext.example"))
            .contains(Map.of("base", "a@mine.example", "destination", "x/@ext.example"));
    }

    @Test
    void templateVariableShouldMatchASegmentHoldingALowerCaseEncodedSlash() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/users/{user}");
        assertThat(rule.match("GET", "/users/a%2fb"))
            .contains(Map.of("user", "a/b"));
    }

    @Test
    void encodedSlashShouldNotActAsASegmentSeparator() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/forwards/{base}/targets/{destination}/{other}");
        assertThat(rule.matches("PUT", "/forwards/a@mine.example/targets/x%2F@ext.example")).isFalse();
    }

    @Test
    void localPartWildcardShouldMatchASegmentHoldingAnEncodedSlash() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/users/%@{domain}");
        assertThat(rule.match("GET", "/users/a%2Fb@mine.example"))
            .contains(Map.of("domain", "mine.example"));
    }

    @Test
    void encodedPercentShouldBeCapturedAsPercent() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/users/{user}");
        assertThat(rule.match("GET", "/users/a%252Fb"))
            .contains(Map.of("user", "a%2Fb"));
    }

    @Test
    void encodedPercentAndEncodedSlashShouldNotCaptureTheSameValue() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/users/{user}/rename/{user}");
        assertThat(rule.matches("POST", "/users/a%252Fb/rename/a%2Fb")).isFalse();
    }

    @Test
    void plusInQueryShouldStillBeFormDecoded() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/users?name={name}");
        assertThat(rule.match("GET", "/users?name=a+b"))
            .contains(Map.of("name", "a b"));
    }

    // --- Template variable: single segment only ---

    @Test
    void templateVariableShouldMatchSingleSegment() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/abc/{def}/ghi");
        assertThat(rule.matches("GET", "/abc/xxx/ghi")).isTrue();
    }

    @Test
    void templateVariableShouldNotMatchMultipleSegments() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/abc/{def}/ghi");
        assertThat(rule.matches("GET", "/abc/xxx/yyy/ghi")).isFalse();
    }

    @Test
    void templateVariableShouldNotMatchEmptySegment() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/abc/{def}/ghi");
        assertThat(rule.matches("GET", "/abc//ghi")).isFalse();
    }

    @Test
    void templateVariableShouldMatchSpecialCharsWithinSegment() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/users/{user}/quota");
        assertThat(rule.matches("GET", "/users/bob@example.com/quota")).isTrue();
    }

    @Test
    void templateVariableAtEndShouldNotMatchFurtherSegments() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}");
        assertThat(rule.matches("GET", "/domains/example.com/extra")).isFalse();
    }

    @Test
    void multipleTemplateVariablesShouldEachMatchOneSegment() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/a/{x}/{y}/b");
        assertThat(rule.matches("GET", "/a/foo/bar/b")).isTrue();
        assertThat(rule.matches("GET", "/a/foo/bar/baz/b")).isFalse();
    }

    // --- Wildcard ---

    @Test
    void wildcardShouldMatchAnything() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}/aliases/*");
        assertThat(rule.matches("GET", "/domains/example.com/aliases/bob@example.com")).isTrue();
    }

    @Test
    void wildcardShouldMatchMultipleSegments() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/prefix/*");
        assertThat(rule.matches("GET", "/prefix/a/b/c")).isTrue();
    }

    @Test
    void wildcardShouldMatchEmptySuffix() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/prefix/*");
        assertThat(rule.matches("GET", "/prefix/")).isTrue();
    }

    @Test
    void wildcardShouldNotMatchUnrelatedPrefix() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/prefix/*");
        assertThat(rule.matches("GET", "/other/foo")).isFalse();
    }

    // --- Exact match ---

    @Test
    void exactPatternShouldMatchExactPath() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/domains");
        assertThat(rule.matches("GET", "/domains")).isTrue();
    }

    @Test
    void exactPatternShouldNotMatchPrefix() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/domains");
        assertThat(rule.matches("GET", "/domains/example.com")).isFalse();
    }

    @Test
    void exactPatternShouldNotMatchLongerPath() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/abc");
        assertThat(rule.matches("GET", "/abcdef")).isFalse();
    }

    // --- Verb matching ---

    @Test
    void emptyVerbListShouldAllowAllVerbs() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/domains");
        assertThat(rule.matches("GET", "/domains")).isTrue();
        assertThat(rule.matches("POST", "/domains")).isTrue();
        assertThat(rule.matches("DELETE", "/domains")).isTrue();
    }

    @Test
    void verbMatchShouldBeCaseInsensitive() {
        AllowedUrl rule = new AllowedUrl(List.of("GET"), "/domains");
        assertThat(rule.matches("get", "/domains")).isTrue();
        assertThat(rule.matches("Get", "/domains")).isTrue();
    }

    @Test
    void verbMatchShouldIgnoreTheCaseOfBothTheRuleAndTheMethod() {
        AllowedUrl rule = new AllowedUrl(List.of("Delete", "pUT"), "/domains");
        assertThat(rule.matches("dELETE", "/domains")).isTrue();
        assertThat(rule.matches("put", "/domains")).isTrue();
        assertThat(rule.matches("POST", "/domains")).isFalse();
        assertThat(rule.verbs()).containsExactly("Delete", "pUT");
    }

    @Test
    void deniedGetRuleShouldAlsoMatchHead() {
        AllowedUrl denied = new AllowedUrl(List.of("GET", "DELETE"), "/domains/{domain}/tasks/{id}", true);
        assertThat(denied.matches("HEAD", "/domains/mine.example/tasks/abc")).isTrue();
    }

    @Test
    void getRuleShouldMatchHeadCaseInsensitively() {
        AllowedUrl rule = new AllowedUrl(List.of("get"), "/domains");
        assertThat(rule.matches("head", "/domains")).isTrue();
    }

    @Test
    void headRuleShouldNotMatchGet() {
        AllowedUrl rule = new AllowedUrl(List.of("HEAD"), "/domains");
        assertThat(rule.matches("GET", "/domains")).isFalse();
    }

    @Test
    void ruleWithoutGetShouldNotMatchHead() {
        AllowedUrl rule = new AllowedUrl(List.of("DELETE", "PUT"), "/domains");
        assertThat(rule.matches("HEAD", "/domains")).isFalse();
    }

    @Test
    void shouldRejectVerbNotInList() {
        AllowedUrl rule = new AllowedUrl(List.of("GET", "PUT"), "/domains");
        assertThat(rule.matches("DELETE", "/domains")).isFalse();
    }

    @Test
    void shouldAllowVerbInList() {
        AllowedUrl rule = new AllowedUrl(List.of("GET", "PUT"), "/domains");
        assertThat(rule.matches("PUT", "/domains")).isTrue();
    }

    @Test
    void shouldRejectWhenVerbMatchesButPathDoesNot() {
        AllowedUrl rule = new AllowedUrl(List.of("GET"), "/domains");
        assertThat(rule.matches("GET", "/users")).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"/users/a+b@mine.example", "/", "", "/a//b/", "/users/a%2Bb", "/x%2F..%2Fy/z",
        "/a%25b/c", "/%E2%82%AC/%2f", "/trailing%20/"})
    void segmentWiseDecodedPathShouldDecodeEachSegmentAndKeepItsSlashesApart(String rawPath) {
        String expected = Arrays.stream(rawPath.split("/", -1))
            .map(segment -> AllowedUrl.decodePath(segment).replace('/', Character.MIN_LOW_SURROGATE))
            .collect(Collectors.joining("/"));
        assertThat(AllowedUrl.segmentWiseDecodedPath(rawPath)).isEqualTo(expected);
    }

    @Test
    void adjacentVariablesShouldNotSplitAnEncodedPercent() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/{domain}{user}");
        assertThat(rule.match("GET", "/x%25"))
            .contains(Map.of("domain", "x", "user", "%"));
    }

    @Test
    void adjacentVariablesShouldNotSplitAnEncodedSlash() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/{domain}{user}");
        assertThat(rule.match("GET", "/x%2F"))
            .contains(Map.of("domain", "x", "user", "/"));
    }

    @Test
    void literalShouldNotMatchInsideAnEncodedPercent() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/*25ab");
        assertThat(rule.matches("GET", "/x%25ab")).isFalse();
    }

    @Test
    void literalShouldNotMatchInsideAnEncodedSlash() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/*2Fab");
        assertThat(rule.matches("GET", "/x%2Fab")).isFalse();
    }

    @Test
    void encodedPercentAndEncodedSlashShouldBeCapturedApart() {
        AllowedUrl rule = new AllowedUrl(List.of(), "/users/{user}");
        assertThat(rule.match("GET", "/users/a%252Fb")).contains(Map.of("user", "a%2Fb"));
        assertThat(rule.match("GET", "/users/a%2Fb")).contains(Map.of("user", "a/b"));
    }

    @Test
    void segmentWiseDecodedPathShouldReturnAPathWithoutPercentUnchanged() {
        String rawPath = "/users/a+b@mine.example/mailboxes";
        assertThat(AllowedUrl.segmentWiseDecodedPath(rawPath)).isSameAs(rawPath);
    }

    @Test
    void oneTargetShouldBeMatchedByEveryRuleLikeItsUri() {
        AllowedUrl.Target target = AllowedUrl.Target.of("PUT", "/forwards/a@mine.example/targets/x%2F@ext.example?force=true");
        List<AllowedUrl> rules = List.of(
            new AllowedUrl(List.of("GET"), "/forwards/{base}/targets/{destination}"),
            new AllowedUrl(List.of(), "/forwards/%@{domain}/targets/{destination}?force=true"),
            new AllowedUrl(List.of("PUT"), "/forwards/{base}/targets/{destination}"),
            new AllowedUrl(List.of("PUT"), "/forwards/{base}/targets/{destination}?force=false"));

        assertThat(rules).allSatisfy(rule -> assertThat(rule.match(target))
            .isEqualTo(rule.match("PUT", "/forwards/a@mine.example/targets/x%2F@ext.example?force=true")));
        assertThat(rules.get(1).match(target))
            .contains(Map.of("domain", "mine.example", "destination", "x/@ext.example"));
    }

    @Nested
    class QueryParameterMatching {

        @Test
        void shouldMatchWhenRequiredQueryParamPresent() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}");
            assertThat(rule.matches("GET", "/users?domain=example.com")).isTrue();
        }

        @Test
        void shouldNotMatchWhenRequiredQueryParamMissing() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}");
            assertThat(rule.matches("GET", "/users")).isFalse();
        }

        @Test
        void shouldNotMatchWhenRequiredQueryParamHasDifferentName() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}");
            assertThat(rule.matches("GET", "/users?tenant=example.com")).isFalse();
        }

        @Test
        void shouldMatchWithExtraQueryParams() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}");
            assertThat(rule.matches("GET", "/users?domain=example.com&limit=10")).isTrue();
        }

        @Test
        void shouldMatchLiteralQueryParamValue() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?active=true");
            assertThat(rule.matches("GET", "/users?active=true")).isTrue();
            assertThat(rule.matches("GET", "/users?active=false")).isFalse();
        }

        @Test
        void shouldCaptureQueryParamVariable() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}");
            Optional<Map<String, String>> result = rule.match("GET", "/users?domain=example.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "example.com");
        }

        @Test
        void shouldCaptureQueryParamAndPathVariableTogether() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}/users?limit={limit}");
            Optional<Map<String, String>> result = rule.match("GET", "/domains/example.com/users?limit=10");
            assertThat(result).isPresent();
            assertThat(result.get())
                .containsEntry("domain", "example.com")
                .containsEntry("limit", "10");
        }

        @Test
        void shouldDecodeUrlEncodedQueryParamValue() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}");
            Optional<Map<String, String>> result = rule.match("GET", "/users?domain=example%2Ecom");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "example.com");
        }

        @Test
        void shouldNotMatchPathWithoutQueryWhenQueryRequired() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}");
            assertThat(rule.matches("GET", "/users")).isFalse();
        }

        @Test
        void patternWithoutQueryShouldMatchPathWithQueryParams() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users");
            assertThat(rule.matches("GET", "/users?limit=10")).isTrue();
        }

        @Test
        void shouldMatchWhenMultipleRequiredParamsPresentInSameOrder() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}&active=true");
            assertThat(rule.matches("GET", "/users?domain=example.com&active=true")).isTrue();
        }

        @Test
        void shouldMatchWhenMultipleRequiredParamsPresentInReverseOrder() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}&active=true");
            assertThat(rule.matches("GET", "/users?active=true&domain=example.com")).isTrue();
        }

        @Test
        void shouldNotMatchWhenOneOfMultipleRequiredParamsIsMissing() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}&active=true");
            assertThat(rule.matches("GET", "/users?domain=example.com")).isFalse();
        }

        @Test
        void shouldNotMatchWhenAllRequiredParamsMissing() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}&active=true");
            assertThat(rule.matches("GET", "/users")).isFalse();
        }

        @Test
        void shouldMatchWithExtraParamsAlongsideMultipleRequiredParams() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}&active=true");
            assertThat(rule.matches("GET", "/users?limit=10&domain=example.com&active=true")).isTrue();
        }

        @Test
        void shouldCaptureMultipleQueryParamVariables() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}&page={page}");
            Optional<Map<String, String>> result = rule.match("GET", "/users?domain=example.com&page=2");
            assertThat(result).isPresent();
            assertThat(result.get())
                .containsEntry("domain", "example.com")
                .containsEntry("page", "2");
        }

        @Test
        void shouldCaptureMultipleQueryParamVariablesInReverseOrder() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}&page={page}");
            Optional<Map<String, String>> result = rule.match("GET", "/users?page=2&domain=example.com");
            assertThat(result).isPresent();
            assertThat(result.get())
                .containsEntry("domain", "example.com")
                .containsEntry("page", "2");
        }

        @Test
        void shouldMatchMixOfCapturedAndLiteralParams() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}&active=true");
            Optional<Map<String, String>> result = rule.match("GET", "/users?active=true&domain=example.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "example.com");
        }

        @Test
        void shouldNotMatchWhenLiteralParamValueWrongAmongMultiple() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users?domain={domain}&active=true");
            assertThat(rule.matches("GET", "/users?domain=example.com&active=false")).isFalse();
        }

        // --- Same variable in path AND query ---

        @Test
        void sameVariableInPathAndQueryBothConsistentShouldMatch() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}/users?domain={domain}");
            Optional<Map<String, String>> result = rule.match("GET", "/domains/example.com/users?domain=example.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "example.com");
        }

        @Test
        void sameVariableInPathAndQueryWithDifferentValuesShouldNotMatch() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}/users?domain={domain}");
            assertThat(rule.matches("GET", "/domains/example.com/users?domain=other.com")).isFalse();
        }

        // --- Same variable twice in the path ---

        @Test
        void sameVariableTwiceInPathShouldMatchConsistentValues() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}/team-mailboxes/{mailbox}/members/%@{domain}");
            Optional<Map<String, String>> result = rule.match("PUT", "/domains/example.com/team-mailboxes/sales/members/bob@example.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "example.com").containsEntry("mailbox", "sales");
        }

        @Test
        void sameVariableTwiceInPathWithDifferentValuesShouldNotMatch() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}/team-mailboxes/{mailbox}/members/%@{domain}");
            assertThat(rule.matches("PUT", "/domains/example.com/team-mailboxes/sales/members/bob@other.com")).isFalse();
        }

        @Test
        void variableNamesWithUnderscoreShouldBeAccepted() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/tasks/{task_id}");
            assertThat(rule.match("GET", "/tasks/abc")).contains(Map.of("task_id", "abc"));
        }

        // --- Flag-style parameters ---

        @Test
        void valuelessQueryParamPatternShouldRequireParamPresentWithAnyValue() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/quota/users?hasSpecificQuota");
            assertThat(rule.matches("GET", "/quota/users?hasSpecificQuota")).isTrue();
            assertThat(rule.matches("GET", "/quota/users?hasSpecificQuota=")).isTrue();
            assertThat(rule.matches("GET", "/quota/users?hasSpecificQuota=true")).isTrue();
            assertThat(rule.matches("GET", "/quota/users")).isFalse();
        }

        @Test
        void valuelessQueryParamPatternShouldBeSupportedAmongValuedOnes() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/messages?user={user}&useSavedDate");
            assertThat(rule.matches("DELETE", "/messages?user=bob@example.com&useSavedDate")).isTrue();
            assertThat(rule.matches("DELETE", "/messages?user=bob@example.com")).isFalse();
        }

        // --- Other parameters placeholder ---

        @Test
        void otherParamsPlaceholderShouldImposeNoConstraint() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users/%@{domain}/templates?action=provision&from=%@{domain}&{params}");
            assertThat(rule.matches("POST", "/users/bob@example.com/templates?action=provision&from=carol@example.com")).isTrue();
            assertThat(rule.matches("POST", "/users/bob@example.com/templates?action=provision&from=carol@example.com&folderName=a&prune"))
                .isTrue();
            assertThat(rule.matches("POST", "/users/bob@example.com/templates?from=carol@example.com")).isFalse();
        }

        @Test
        void otherParamsPlaceholderShouldKeepListedParamsBound() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users/%@{domain}/templates?action=provision&from=%@{domain}&{params}");
            assertThat(rule.matches("POST", "/users/bob@example.com/templates?action=provision")).isFalse();
            assertThat(rule.matches("POST", "/users/bob@example.com/templates?action=provision&from=victim@other.com")).isFalse();
            assertThat(rule.matches("POST", "/users/bob@example.com/templates?from=victim@other.com&action=provision&folderName=INBOX"))
                .isFalse();
            assertThat(rule.matches("POST", "/users/bob@example.com/templates?action=provision&from=carol@example.com&from=victim@other.com"))
                .isFalse();
        }

        @Test
        void otherParamsPlaceholderShouldBeTheWholeQuery() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/tasks?{query_params}");
            assertThat(rule.matches("GET", "/tasks")).isTrue();
            assertThat(rule.matches("GET", "/tasks?status=failed")).isTrue();
        }

        @Test
        void otherParamsPlaceholderShouldNotCaptureAnyVariable() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/tasks?{domain}");
            assertThat(rule.match("GET", "/tasks?domain=other.com")).contains(Map.of());
        }

        @Test
        void emptyValuePatternShouldRequireFlagParamPresent() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/quota/users?hasSpecificQuota=");
            assertThat(rule.matches("GET", "/quota/users?hasSpecificQuota")).isTrue();
            assertThat(rule.matches("GET", "/quota/users?hasSpecificQuota=")).isTrue();
            assertThat(rule.matches("GET", "/quota/users")).isFalse();
            assertThat(rule.matches("GET", "/quota/users?hasSpecificQuota=true")).isFalse();
        }

        @Test
        void starValuePatternShouldRequireFlagParamPresentWithAnyValue() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/quota/users?hasSpecificQuota=*");
            assertThat(rule.matches("GET", "/quota/users?hasSpecificQuota")).isTrue();
            assertThat(rule.matches("GET", "/quota/users?hasSpecificQuota=true")).isTrue();
            assertThat(rule.matches("GET", "/quota/users")).isFalse();
        }
    }

    @Nested
    class DuplicatedPatternParameters {

        @Test
        void aParameterListedTwiceShouldBeRejected() {
            assertThatThrownBy(() -> new AllowedUrl(List.of(), "/messages?user=%@{domain}&user={domain}"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("'user'");
        }

        @Test
        void aParameterListedTwiceWithDifferentLiteralsShouldBeRejected() {
            assertThatThrownBy(() -> new AllowedUrl(List.of(), "/users?action=a&action=b"))
                .isInstanceOf(IllegalArgumentException.class);
        }

        @Test
        void aFlagListedTwiceShouldBeRejected() {
            assertThatThrownBy(() -> new AllowedUrl(List.of(), "/quota/users?hasSpecificQuota&hasSpecificQuota=true"))
                .isInstanceOf(IllegalArgumentException.class);
        }

        @Test
        void aDeniedRuleListingAParameterTwiceShouldBeRejected() {
            assertThatThrownBy(() -> new AllowedUrl(List.of(), "/messages?user=%@{domain}&user={domain}", true))
                .isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Nested
    class RepeatedQueryParameters {

        @Test
        void allowRuleShouldNotMatchRepeatedConstrainedParamWhateverTheOrder() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/messages?user=%@{domain}");
            assertThat(rule.matches("DELETE", "/messages?user=victim@other.com&olderThan=1d&user=me@mine.com")).isFalse();
            assertThat(rule.matches("DELETE", "/messages?user=me@mine.com&olderThan=1d&user=victim@other.com")).isFalse();
        }

        @Test
        void allowRuleShouldNotMatchRepeatedConstrainedParamEvenWithSameValue() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/quota/users?domain={domain}");
            assertThat(rule.matches("GET", "/quota/users?domain=mine.com&domain=mine.com")).isFalse();
        }

        @Test
        void allowRuleShouldNotMatchRepeatedParamWhenOneNameIsPercentEncoded() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/quota/users?domain={domain}");
            assertThat(rule.matches("GET", "/quota/users?%64omain=other.com&domain=mine.com")).isFalse();
        }

        @Test
        void allowRuleShouldNotMatchRepeatedValuelessParam() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/quota/users?hasSpecificQuota");
            assertThat(rule.matches("GET", "/quota/users?hasSpecificQuota&hasSpecificQuota=true")).isFalse();
        }

        @Test
        void allowRuleWithSeveralParamsShouldNotMatchWhenOneIsRepeated() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}/addressbooks/{id}?action=copyFrom&sourceDomain={domain}");
            assertThat(rule.matches("POST", "/domains/mine.com/addressbooks/x?action=copyFrom&sourceDomain=other.com&sourceDomain=mine.com")).isFalse();
            assertThat(rule.matches("POST", "/domains/mine.com/addressbooks/x?action=copyFrom&sourceDomain=mine.com&sourceDomain=other.com")).isFalse();
        }

        @Test
        void allowRuleShouldNotMatchParamRepeatedThreeTimes() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/quota/users?domain={domain}");
            assertThat(rule.matches("GET", "/quota/users?domain=mine.com&domain=mine.com&domain=other.com")).isFalse();
        }

        @Test
        void rulesSharingATargetShouldAllSeeTheRepetition() {
            AllowedUrl.Target target = AllowedUrl.Target.of("DELETE", "/messages?user=me@mine.com&user=victim@other.com");
            AllowedUrl deny = new AllowedUrl(List.of(), "/messages?user={user}", true);
            AllowedUrl allow = new AllowedUrl(List.of(), "/messages?user=%@{domain}");
            assertThat(deny.match(target)).isPresent();
            assertThat(allow.match(target)).isEmpty();
            assertThat(deny.match(target)).isPresent();
        }

        @Test
        void allowRuleShouldIgnoreRepetitionOfUnconstrainedParam() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/quota/users?domain={domain}");
            assertThat(rule.match("GET", "/quota/users?domain=mine.com&component=a&component=b"))
                .contains(Map.of("domain", "mine.com"));
        }

        @Test
        void allowRuleWithoutQueryConstraintShouldAcceptRepeatedParams() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/healthcheck/checks");
            assertThat(rule.matches("GET", "/healthcheck/checks?check=a&check=b")).isTrue();
        }

        @ParameterizedTest
        @ValueSource(strings = {
            "/domains/mine.example/users?limit=%",
            "/domains/mine.example/users?limit=%2",
            "/domains/mine.example/users?limit=%zz",
            "/domains/mine.example/users?%u=1"})
        void ruleWithoutQueryConstraintShouldNotThrowOnMalformedQueryEscape(String uri) {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}/users");
            assertThatCode(() -> rule.match("GET", uri)).doesNotThrowAnyException();
        }

        @Test
        void denyRuleShouldMatchRepeatedConstrainedParamWhateverTheOrder() {
            AllowedUrl rule = new AllowedUrl(List.of("POST"), "/users/{user}?action=deleteData", true);
            assertThat(rule.matches("POST", "/users/bob@x?action=deleteData&action=noop")).isTrue();
            assertThat(rule.matches("POST", "/users/bob@x?action=noop&action=deleteData")).isTrue();
        }

        @Test
        void denyRuleShouldMatchRepeatedParamWhenOneNameIsPercentEncoded() {
            AllowedUrl rule = new AllowedUrl(List.of("POST"), "/users/{user}?action=deleteData", true);
            assertThat(rule.matches("POST", "/users/bob@x?%61ction=deleteData&action=noop")).isTrue();
        }

        @Test
        void denyRuleShouldStillRequireItsOtherParams() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users/{user}?action=deleteData&force=true", true);
            assertThat(rule.matches("POST", "/users/bob@x?action=a&action=b")).isFalse();
            assertThat(rule.matches("POST", "/users/bob@x?action=a&action=b&force=false")).isFalse();
            assertThat(rule.matches("POST", "/users/bob@x?action=a&action=b&force=true")).isTrue();
        }

        @Test
        void denyRuleShouldStillNotMatchSingleOtherValue() {
            AllowedUrl rule = new AllowedUrl(List.of("POST"), "/users/{user}?action=deleteData", true);
            assertThat(rule.matches("POST", "/users/bob@x?action=noop")).isFalse();
        }
    }

    @Nested
    class MultiVariableRestrictions {

        @Test
        void twoDistinctVariablesInPathBothMatchingRestrictions() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domainA}/aliases/{domainB}");
            Optional<Map<String, String>> result = rule.match("GET", "/domains/example.com/aliases/other.com");
            assertThat(result).isPresent();
            assertThat(result.get())
                .containsEntry("domainA", "example.com")
                .containsEntry("domainB", "other.com");
        }

        @Test
        void pathVariableAndQueryVariableBothCaptured() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}/users?tenant={tenant}");
            Optional<Map<String, String>> result = rule.match("GET", "/domains/example.com/users?tenant=acme.com");
            assertThat(result).isPresent();
            assertThat(result.get())
                .containsEntry("domain", "example.com")
                .containsEntry("tenant", "acme.com");
        }

        @Test
        void pathVariableAndQueryVariableBothCapturedReverseQueryOrder() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}/users?tenant={tenant}&active=true");
            Optional<Map<String, String>> result = rule.match("GET", "/domains/example.com/users?active=true&tenant=acme.com");
            assertThat(result).isPresent();
            assertThat(result.get())
                .containsEntry("domain", "example.com")
                .containsEntry("tenant", "acme.com");
        }
    }

    @Nested
    class CapturedVariables {

        @Test
        void matchShouldReturnEmptyWhenNotMatched() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}");
            assertThat(rule.match("GET", "/users/foo")).isEmpty();
        }

        @Test
        void matchShouldReturnCapturedVariable() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}");
            Optional<Map<String, String>> result = rule.match("GET", "/domains/example.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "example.com");
        }

        @Test
        void matchShouldReturnMultipleCapturedVariables() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/a/{x}/{y}/b");
            Optional<Map<String, String>> result = rule.match("GET", "/a/foo/bar/b");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("x", "foo").containsEntry("y", "bar");
        }

        @Test
        void matchShouldReturnEmptyMapWhenNoVariables() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains");
            Optional<Map<String, String>> result = rule.match("GET", "/domains");
            assertThat(result).isPresent();
            assertThat(result.get()).isEmpty();
        }

        @Test
        void matchShouldReturnEmptyWhenVerbMismatches() {
            AllowedUrl rule = new AllowedUrl(List.of("GET"), "/domains/{domain}");
            assertThat(rule.match("DELETE", "/domains/example.com")).isEmpty();
        }
    }

    @Nested
    class EmailLocalPartWildcard {

        @Test
        void percentShouldMatchLocalPartOfEmail() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users/%@{domain}/*");
            assertThat(rule.matches("GET", "/users/bob@example.com/mailboxes")).isTrue();
        }

        @Test
        void percentShouldNotMatchAcrossAtSign() {
            // % only matches [^@/]+, so a bare segment without @ should not match
            AllowedUrl rule = new AllowedUrl(List.of(), "/users/%@{domain}/*");
            assertThat(rule.matches("GET", "/users/bob/mailboxes")).isFalse();
        }

        @Test
        void percentShouldNotMatchAcrossSlash() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users/%@{domain}/*");
            assertThat(rule.matches("GET", "/users/bob/extra@example.com/mailboxes")).isFalse();
        }

        @Test
        void percentShouldNotCaptureLocalPartVariable() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users/%@{domain}/*");
            Optional<Map<String, String>> result = rule.match("GET", "/users/bob@example.com/mailboxes");
            assertThat(result).isPresent();
            // only 'domain' should be captured, not the local part
            assertThat(result.get()).containsOnlyKeys("domain");
            assertThat(result.get()).containsEntry("domain", "example.com");
        }

        @Test
        void percentShouldMatchAnyLocalPart() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users/%@{domain}/*");
            assertThat(rule.matches("GET", "/users/alice@example.com/quota")).isTrue();
            assertThat(rule.matches("GET", "/users/charlie.d@example.com/mailboxes/INBOX")).isTrue();
        }

        @Test
        void percentAtDomainShouldCaptureDomainForRestriction() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users/%@{domain}/*");
            Optional<Map<String, String>> alice = rule.match("GET", "/users/alice@example.com/quota");
            assertThat(alice).isPresent();
            assertThat(alice.get()).containsEntry("domain", "example.com");

            Optional<Map<String, String>> bob = rule.match("GET", "/users/bob@other.com/mailboxes");
            assertThat(bob).isPresent();
            assertThat(bob.get()).containsEntry("domain", "other.com");
        }

        @Test
        void percentPatternShouldNotMatchMissingLocalPart() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/users/%@{domain}/*");
            // "@example.com" has no local part: % requires at least one char
            assertThat(rule.matches("GET", "/users/@example.com/mailboxes")).isFalse();
        }
    }

    @Nested
    class EmailQueryParamMatching {

        @Test
        void percentAtDomainInQueryParamShouldMatchEmailValue() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/messages?user=%@{domain}");
            assertThat(rule.matches("DELETE", "/messages?user=btellier@linagora.com")).isTrue();
        }

        @Test
        void percentAtDomainInQueryParamShouldCapturesDomain() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/messages?user=%@{domain}");
            Optional<Map<String, String>> result = rule.match("DELETE", "/messages?user=btellier@linagora.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "linagora.com");
        }

        @Test
        void percentAtDomainInQueryParamShouldMatchWithExtraParams() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/messages?user=%@{domain}");
            assertThat(rule.matches("DELETE",
                "/messages?olderThan=1d&mailbox=Trash&user=btellier@linagora.com&useSavedDate=")).isTrue();
        }

        @Test
        void percentAtDomainInQueryParamShouldNotMatchBareUsername() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/messages?user=%@{domain}");
            assertThat(rule.matches("DELETE", "/messages?user=btellier")).isFalse();
        }
    }

    @Nested
    class MailingListPatterns {

        @Test
        void listsSubDomainPatternShouldCaptureTenantDomain() {
            AllowedUrl rule = new AllowedUrl(List.of("GET"), "/mailingLists/%@lists.{domain}");
            Optional<Map<String, String>> result = rule.match("GET", "/mailingLists/sales@lists.linagora.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "linagora.com");
        }

        @Test
        void flatDomainPatternShouldCaptureTenantDomain() {
            AllowedUrl rule = new AllowedUrl(List.of("GET"), "/mailingLists/%@{domain}");
            Optional<Map<String, String>> result = rule.match("GET", "/mailingLists/sales@linagora.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "linagora.com");
        }

        @Test
        void flatDomainPatternShouldCaptureWholeListsSubDomain() {
            // Ensures a lists.* address is never mistaken for a tenant domain: the restriction
            // on {domain} then rejects it, which is why the lists.{domain} rule must come first.
            AllowedUrl rule = new AllowedUrl(List.of("GET"), "/mailingLists/%@{domain}");
            Optional<Map<String, String>> result = rule.match("GET", "/mailingLists/sales@lists.linagora.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "lists.linagora.com");
        }

        @Test
        void listsSubDomainPatternShouldNotMatchAnotherTenant() {
            AllowedUrl rule = new AllowedUrl(List.of("GET"), "/mailingLists/%@lists.{domain}");
            Optional<Map<String, String>> result = rule.match("GET", "/mailingLists/sales@lists.other.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "other.com");
        }

        @Test
        void memberPatternShouldCaptureListDomainRatherThanMemberDomain() {
            AllowedUrl rule = new AllowedUrl(List.of("PUT", "DELETE"), "/mailingLists/%@lists.{domain}/members/*");
            Optional<Map<String, String>> result = rule.match("PUT",
                "/mailingLists/sales@lists.linagora.com/members/bob@linagora.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "linagora.com");
        }

        @Test
        void memberPatternShouldNotMatchOwnerManagement() {
            AllowedUrl rule = new AllowedUrl(List.of("PUT", "DELETE"), "/mailingLists/%@lists.{domain}/members/*");
            assertThat(rule.matches("PUT", "/mailingLists/sales@lists.linagora.com/owners/bob@linagora.com")).isFalse();
        }

        @Test
        void memberPatternShouldNotMatchListDeletion() {
            AllowedUrl rule = new AllowedUrl(List.of("PUT", "DELETE"), "/mailingLists/%@lists.{domain}/members/*");
            assertThat(rule.matches("DELETE", "/mailingLists/sales@lists.linagora.com")).isFalse();
        }

        @Test
        void domainQueryParamPatternShouldCaptureTenantDomain() {
            AllowedUrl rule = new AllowedUrl(List.of("GET"), "/mailingLists?domain=lists.{domain}");
            Optional<Map<String, String>> result = rule.match("GET", "/mailingLists?domain=lists.linagora.com");
            assertThat(result).isPresent();
            assertThat(result.get()).containsEntry("domain", "linagora.com");
        }

        @Test
        void domainQueryParamPatternShouldNotMatchUnfilteredListing() {
            AllowedUrl rule = new AllowedUrl(List.of("GET"), "/mailingLists?domain={domain}");
            assertThat(rule.matches("GET", "/mailingLists")).isFalse();
        }
    }

    @Nested
    class DeniedFlag {

        @Test
        void defaultConstructorShouldNotBeDenied() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains");
            assertThat(rule.isDenied()).isFalse();
        }

        @Test
        void explicitFalseShouldNotBeDenied() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains", false);
            assertThat(rule.isDenied()).isFalse();
        }

        @Test
        void explicitTrueShouldBeDenied() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains", true);
            assertThat(rule.isDenied()).isTrue();
        }

        @Test
        void deniedRuleStillMatchesVerbAndPath() {
            AllowedUrl rule = new AllowedUrl(List.of("DELETE"), "/domains/{domain}", true);
            assertThat(rule.match("DELETE", "/domains/example.com")).isPresent();
        }

        @Test
        void deniedRuleDoesNotMatchWrongVerb() {
            AllowedUrl rule = new AllowedUrl(List.of("DELETE"), "/domains/{domain}", true);
            assertThat(rule.match("GET", "/domains/example.com")).isEmpty();
        }

        @Test
        void deniedRuleWithNoVerbMatchesAllVerbs() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}", true);
            assertThat(rule.match("GET", "/domains/example.com")).isPresent();
            assertThat(rule.match("DELETE", "/domains/example.com")).isPresent();
            assertThat(rule.match("POST", "/domains/example.com")).isPresent();
        }

        @Test
        void deniedRuleDoesNotMatchDifferentPath() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{domain}/forbidden", true);
            assertThat(rule.match("GET", "/domains/example.com/aliases")).isEmpty();
        }
    }

    @Nested
    class WildcardLineTerminators {

        @Test
        void starShouldMatchEncodedLineTerminators() {
            AllowedUrl rule = new AllowedUrl(List.of("DELETE"), "/users/%@{domain}/*", true);

            assertThat(rule.matches("DELETE", "/users/bob@mine.example/x%0A")).isTrue();
            assertThat(rule.matches("DELETE", "/users/bob@mine.example/%0D")).isTrue();
            assertThat(rule.matches("DELETE", "/users/bob@mine.example/%C2%85")).isTrue();
            assertThat(rule.matches("DELETE", "/users/bob@mine.example/%E2%80%A8")).isTrue();
            assertThat(rule.matches("DELETE", "/users/bob@mine.example/%E2%80%A9")).isTrue();
        }

        @Test
        void starShouldMatchALineTerminatorBeforeTheQuery() {
            AllowedUrl rule = new AllowedUrl(List.of("PUT", "DELETE"), "/events/*", true);

            assertThat(rule.matches("DELETE", "/events/%E2%80%A8?")).isTrue();
        }

        @Test
        void valuelessFlagShouldMatchAValueHoldingALineTerminator() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/domains/{targetDomain}/addressbooks/{id}?sourceDomain", true);

            assertThat(rule.matches("POST", "/domains/mine.example/addressbooks/book?action=copyFrom&sourceDomain=other.com%0A")).isTrue();
        }

        @Test
        void starValueShouldMatchAValueHoldingALineTerminator() {
            AllowedUrl rule = new AllowedUrl(List.of(), "/quota/users?hasSpecificQuota=*", true);

            assertThat(rule.matches("GET", "/quota/users?hasSpecificQuota=%0Ax")).isTrue();
        }
    }

    @Nested
    class OperatorTests {

        @Test
        void equalsShouldReturnClaimValueUnchanged() {
            assertThat(Operator.EQUALS.extractExpectedValue("example.com")).isEqualTo("example.com");
        }

        @Test
        void hasDomainShouldExtractDomainFromEmail() {
            assertThat(Operator.HAS_DOMAIN.extractExpectedValue("bob@example.com")).isEqualTo("example.com");
        }

        @ParameterizedTest
        @ValueSource(strings = {"a@b@example.com", "a@@example.com", "admin@mine.example@", "admin@","admin@ ", "@", "@mine.example", " @mine.example"})
        void hasDomainShouldThrowWhenEmailHasNoSingleDomainPart(String claimValue) {
            assertThatThrownBy(() -> Operator.HAS_DOMAIN.extractExpectedValue(claimValue))
                .isInstanceOf(AccessForbiddenException.class);
        }

        @Test
        void hasDomainShouldThrowWhenEmailHasNoAtSign() {
            assertThatThrownBy(() -> Operator.HAS_DOMAIN.extractExpectedValue("not-an-email"))
                .isInstanceOf(AccessForbiddenException.class);
        }

        @Test
        void hasDomainShouldThrowWhenEmailIsEmpty() {
            assertThatThrownBy(() -> Operator.HAS_DOMAIN.extractExpectedValue(""))
                .isInstanceOf(AccessForbiddenException.class);
        }
    }
}
