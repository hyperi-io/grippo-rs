// Project:   grippo
// File:      tests/fixtures/dialect/JavaOracle.java
// Purpose:   Writes java.jsonl: Java regexes from Apache-2.0 projects, read by java.util.regex
// Language:  Java
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED
//
// Each corpus pattern is copied from the Apache-2.0 source its row names, constants included,
// so javac reads the string literals as the source does. Rows named `regression:` are ours.
// scripts/dialect_oracle.py runs it in the pinned JDK image. With the argument `stdin` it
// reads `P <base64 pattern>` and `H <base64 haystack>` lines instead of the corpus.

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

public class JavaOracle {
    record Entry(String source, int flags, String pattern) {}

    static final List<Entry> ENTRIES = new ArrayList<>();

    static void e(String source, int flags, String pattern) {
        ENTRIES.add(new Entry(source, flags, pattern));
    }

    static final String CV = "https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/";
    static final String HV = "https://github.com/hibernate/hibernate-validator/blob/18d073d1a7e60c8de2f06ea81a8410141964c1f9/engine/src/main/java/org/hibernate/validator/internal/";
    static final int CASE_INSENSITIVE = Pattern.CASE_INSENSITIVE;

    // commons-validator EmailValidator.java
    static final String SPECIAL_CHARS = "\\p{Cc}\\(\\)<>@,;:'\\\\\\\"\\.\\[\\]";
    static final String VALID_CHARS = "(\\\\[^\\p{Cc}])|[^\\s" + SPECIAL_CHARS + "]";
    static final String QUOTED_USER = "(\"(\\\\\"|[^\"\\p{Cc}])*\")";
    static final String WORD = "((" + VALID_CHARS + "|')+|" + QUOTED_USER + ")";
    static final String EMAIL_REGEX = "^(.+)@(\\S+)$";
    static final String IP_DOMAIN_REGEX = "^\\[((?i)IPv6:)?(.*)\\]$";
    static final String USER_REGEX = "^" + WORD + "(\\." + WORD + ")*$";

    // commons-validator UrlValidator.java
    static final String SCHEME_REGEX = "^\\p{Alpha}[\\p{Alnum}\\+\\-\\.]*";
    static final String AUTHORITY_CHARS_REGEX = "\\p{Alnum}\\-\\.";
    static final String IPV6_REGEX = "[0-9a-fA-F:.]+";
    static final String USERINFO_CHARS_REGEX = "[a-zA-Z0-9%-._~!$&'()*+,;=]";
    static final String USERINFO_FIELD_REGEX =
            USERINFO_CHARS_REGEX + "+" +
            "(?::" + USERINFO_CHARS_REGEX + "*)?@";
    static final String AUTHORITY_REGEX =
            "(?:" + USERINFO_FIELD_REGEX + ")?(?:\\[(" + IPV6_REGEX + ")\\]|([" + AUTHORITY_CHARS_REGEX + "]*))(?::(\\d*))?(.*)?";
    static final String PATH_REGEX = "^(/[-\\w:@&?=+,.!/~*'%$_;\\(\\)]*)?$";
    static final String QUERY_REGEX = "^(\\S*)$";

    // commons-validator DomainValidator.java
    static final String DOMAIN_LABEL_REGEX = "\\p{Alnum}(?>[\\p{Alnum}-]{0,61}\\p{Alnum})?";
    static final String TOP_LABEL_REGEX = "\\p{Alpha}(?>[\\p{Alnum}-]{0,61}\\p{Alnum})?";
    static final String DOMAIN_NAME_REGEX =
            "^(?:" + DOMAIN_LABEL_REGEX + "\\.)+(" + TOP_LABEL_REGEX + ")\\.?$";

    // commons-validator InetAddressValidator.java and ISSNValidator.java
    static final String IPV4_REGEX = "^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$";
    static final String ISSN_REGEX = "(?:ISSN )?(\\d{4})-(\\d{3}[0-9X])$";
    static final String EAN_ISSN_REGEX = "^(977)(?:(\\d{10}))$";

    // hibernate-validator AbstractEmailValidator.java
    static final String LOCAL_PART_ATOM = "[a-z0-9!#$%&'*+/=?^_`{|}~\u0080-\uFFFF-]";
    static final String LOCAL_PART_INSIDE_QUOTES_ATOM = "(?:[a-z0-9!#$%&'*.(),<>\\[\\]:;  @+/=?^_`{|}~\u0080-\uFFFF-]|\\\\\\\\|\\\\\\\")";

    // hibernate-validator DomainNameUtil.java
    static final String DOMAIN_CHARS_WITHOUT_DASH = "[a-z\u0080-\uFFFF0-9!#$%&'*+/=?^_`{|}~]";
    static final String DOMAIN_LABEL = DOMAIN_CHARS_WITHOUT_DASH + "++(?:-++" + DOMAIN_CHARS_WITHOUT_DASH + "++)*+";
    static final String DOMAIN = DOMAIN_LABEL + "(?:\\." + DOMAIN_LABEL + ")*+";
    static final String IP_DOMAIN = "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}";
    static final String IP_V6_DOMAIN =
            "(?:(?:[0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:(?:(?::[0-9a-fA-F]{1,4}){1,6})|:(?:(?::[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(?::[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(?:ffff(:0{1,4}){0,1}:){0,1}(?:(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])\\.){3,3}(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])|(?:[0-9a-fA-F]{1,4}:){1,4}:(?:(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9])\\.){3,3}(?:25[0-5]|(?:2[0-4]|1{0,1}[0-9]){0,1}[0-9]))";

    // seata XSSHttpRequestFilter.java
    static final int MAX_EVENT_HANDLER_LENGTH = 50;
    static final int ON_REPEAT_LIMIT = 5;

    static {
        e(CV + "EmailValidator.java#L44", 0, EMAIL_REGEX);
        e(CV + "EmailValidator.java#L49", 0, IP_DOMAIN_REGEX);
        e(CV + "EmailValidator.java#L50", 0, USER_REGEX);
        e(CV + "UrlValidator.java#L114", 0, SCHEME_REGEX);
        e(CV + "UrlValidator.java#L138", 0, AUTHORITY_REGEX);
        e(CV + "UrlValidator.java#L153", 0, PATH_REGEX);
        e(CV + "UrlValidator.java#L156", 0, QUERY_REGEX);
        e(CV + "DomainValidator.java#L171", 0, DOMAIN_LABEL_REGEX);
        e(CV + "DomainValidator.java#L187", 0, DOMAIN_NAME_REGEX);
        e(CV + "InetAddressValidator.java#L51", 0, IPV4_REGEX);
        e(CV + "InetAddressValidator.java#L64", 0, "\\d{1,3}");
        e(CV + "InetAddressValidator.java#L66", 0, "[^\\s/%]+");
        e(CV + "ISSNValidator.java#L70", 0, "\\d\\d");
        e(CV + "ISSNValidator.java#L72", 0, ISSN_REGEX);
        e(CV + "ISSNValidator.java#L78", 0, EAN_ISSN_REGEX);
        e(HV + "constraintvalidators/AbstractEmailValidator.java#L38", CASE_INSENSITIVE,
                "(?:" + LOCAL_PART_ATOM + "+|\"" + LOCAL_PART_INSIDE_QUOTES_ATOM + "+\")" +
                        "(?:\\." + "(?:" + LOCAL_PART_ATOM + "+|\"" + LOCAL_PART_INSIDE_QUOTES_ATOM + "+\")" + ")*");
        e(HV + "util/DomainNameUtil.java#L36", CASE_INSENSITIVE, DOMAIN + "|\\[" + IP_V6_DOMAIN + "\\]");
        e(HV + "util/DomainNameUtil.java#L43", CASE_INSENSITIVE,
                DOMAIN + "|\\[" + IP_DOMAIN + "\\]|" + "\\[IPv6:" + IP_V6_DOMAIN + "\\]");
        e(HV + "util/DomainNameUtil.java#L27", 0, IP_V6_DOMAIN);
        e("https://github.com/spring-projects/spring-framework/blob/9f08c6f0d4b56e7bbdd760bfc246b1106e8faaaf/spring-core/src/main/java/org/springframework/util/AntPathMatcher.java#L70", 0,
                "\\{[^/]+?\\}");
        e("https://github.com/spring-projects/spring-framework/blob/9f08c6f0d4b56e7bbdd760bfc246b1106e8faaaf/spring-core/src/main/java/org/springframework/util/AntPathMatcher.java#L637", 0,
                "((?s).*)");
        e("https://github.com/apache/tomcat/blob/3e91d564e6a11e31524dee26ad2f364beb5f5845/java/org/apache/tomcat/websocket/Authenticator.java#L41", 0,
                "(\\w+)\\s*=\\s*(\"([^\"]+)\"|([^,=\"]+))\\s*,?");
        e("https://github.com/apache/tomcat/blob/3e91d564e6a11e31524dee26ad2f364beb5f5845/java/org/apache/catalina/util/StringUtil.java#L35", 0,
                "\\s*,\\s*");
        e("https://github.com/apache/tomcat/blob/3e91d564e6a11e31524dee26ad2f364beb5f5845/java/org/apache/tomcat/util/buf/UriUtil.java#L35", 0,
                "!/");
        e("https://github.com/apache/tomcat/blob/3e91d564e6a11e31524dee26ad2f364beb5f5845/java/org/apache/tomcat/util/buf/UriUtil.java#L36", 0,
                "\\*/");
        e("https://github.com/apache/tomcat/blob/3e91d564e6a11e31524dee26ad2f364beb5f5845/java/org/apache/tomcat/util/buf/UriUtil.java#L50", 0,
                Pattern.quote("*/"));
        e("https://github.com/apache/flink/blob/bd85c7e3146d871ae498b5a73dbad88a871746ca/flink-core/src/main/java/org/apache/flink/core/fs/Path.java#L64", 0,
                "/\\p{Alpha}+:/");
        e("https://github.com/apache/flink/blob/bd85c7e3146d871ae498b5a73dbad88a871746ca/flink-core/src/main/java/org/apache/flink/core/fs/Path.java#L67", 0,
                "/{2,}");
        e("https://github.com/apache/flink/blob/bd85c7e3146d871ae498b5a73dbad88a871746ca/flink-runtime/src/main/java/org/apache/flink/runtime/util/Hardware.java#L46", 0,
                "^MemTotal:\\s*(\\d+)\\s+kB$");
        e("https://github.com/apache/cassandra/blob/c220e9fb2d4eedadbe8e192466c43bccda985a8b/src/java/org/apache/cassandra/cql3/Duration.java#L67", 0,
                "\\G(\\d+)(y|Y|mo|MO|mO|Mo|w|W|d|D|h|H|s|S|ms|MS|mS|Ms|us|US|uS|Us|\u00b5s|\u00b5S|ns|NS|nS|Ns|m|M)");
        e("https://github.com/apache/cassandra/blob/c220e9fb2d4eedadbe8e192466c43bccda985a8b/src/java/org/apache/cassandra/cql3/Duration.java#L73", 0,
                "P((\\d+)Y)?((\\d+)M)?((\\d+)D)?(T((\\d+)H)?((\\d+)M)?((\\d+)S)?)?");
        e("https://github.com/apache/cassandra/blob/c220e9fb2d4eedadbe8e192466c43bccda985a8b/src/java/org/apache/cassandra/cql3/Duration.java#L78", 0,
                "P(\\d+)W");
        e("https://github.com/apache/cassandra/blob/c220e9fb2d4eedadbe8e192466c43bccda985a8b/src/java/org/apache/cassandra/cql3/Duration.java#L84", 0,
                "P(\\d{4})-(\\d{2})-(\\d{2})T(\\d{2}):(\\d{2}):(\\d{2})");
        e("https://github.com/apache/cassandra/blob/c220e9fb2d4eedadbe8e192466c43bccda985a8b/src/java/org/apache/cassandra/security/PEMReader.java#L74", CASE_INSENSITIVE,
                "-+BEGIN\\s+.*CERTIFICATE[^-]*-+(?:\\s|\\r|\\n)+([a-z0-9+/=\\r\\n]+)-+END\\s+.*CERTIFICATE[^-]*-+");
        e("https://github.com/apache/cassandra/blob/c220e9fb2d4eedadbe8e192466c43bccda985a8b/src/java/org/apache/cassandra/security/PEMReader.java#L75", CASE_INSENSITIVE,
                "-+BEGIN\\s+.*PRIVATE\\s+KEY[^-]*-+(?:\\s|\\r|\\n)+([a-z0-9+/=\\r\\n]+)-+END\\s+.*PRIVATE\\s+KEY[^-]*-+");
        e("https://github.com/apache/cassandra/blob/c220e9fb2d4eedadbe8e192466c43bccda985a8b/src/java/org/apache/cassandra/cql3/ColumnIdentifier.java#L56", 0,
                "[a-z][a-z0-9_]*");
        e("https://github.com/apache/cassandra/blob/c220e9fb2d4eedadbe8e192466c43bccda985a8b/src/java/org/apache/cassandra/io/sstable/format/Version.java#L36", 0,
                "[a-z]+");
        e("https://github.com/apache/dubbo/blob/c8506d47536b77a2c640dd8c34fbae982985b4aa/dubbo-common/src/main/java/org/apache/dubbo/common/utils/NetUtils.java#L91", 0,
                "^\\d{1,3}(\\.\\d{1,3}){3}\\:\\d{1,5}$");
        e("https://github.com/apache/dubbo/blob/c8506d47536b77a2c640dd8c34fbae982985b4aa/dubbo-common/src/main/java/org/apache/dubbo/common/utils/NetUtils.java#L92", 0,
                "127(\\.\\d{1,3}){3}$");
        e("https://github.com/apache/dubbo/blob/c8506d47536b77a2c640dd8c34fbae982985b4aa/dubbo-common/src/main/java/org/apache/dubbo/common/utils/NetUtils.java#L93", 0,
                "\\d{1,3}(\\.\\d{1,3}){3,5}$");
        e("https://github.com/apache/dubbo/blob/c8506d47536b77a2c640dd8c34fbae982985b4aa/dubbo-common/src/main/java/org/apache/dubbo/common/Version.java#L43", 0,
                "^([0-9]*).*");
        e("https://github.com/apache/storm/blob/2cf0422f10c1d885acfe87cd1efc48192bdd7c6d/storm-client/src/jvm/org/apache/storm/utils/SimpleVersion.java#L22", 0,
                "^(\\d+)[\\.\\-\\_]+(\\d+).*$");
        e("https://github.com/apache/iceberg/blob/d2e525b335f274b08b4239c241dc38317272dc57/api/src/main/java/org/apache/iceberg/catalog/Namespace.java#L32", Pattern.UNICODE_CHARACTER_CLASS,
                "\u0000");
        e("https://github.com/apache/groovy/blob/abc99d4299649b2e0836fc8f80c878cdbb7072b5/benchmark/bench/regexdna.java#L31", 0,
                ">.*\n|\n");
        for (String variant : new String[] { "agggtaaa|tttaccct" ,"[cgt]gggtaaa|tttaccc[acg]", "a[act]ggtaaa|tttacc[agt]t",
                 "ag[act]gtaaa|tttac[agt]ct", "agg[act]taaa|ttta[agt]cct", "aggg[acg]aaa|ttt[cgt]ccct",
                 "agggt[cgt]aa|tt[acg]accct", "agggta[cgt]a|t[acg]taccct", "agggtaa[cgt]|[acg]ttaccct" }) {
            e("https://github.com/apache/groovy/blob/abc99d4299649b2e0836fc8f80c878cdbb7072b5/benchmark/bench/regexdna.java#L35", 0, variant);
        }
        e("https://github.com/apache/cordova-android/blob/e6aa96f7caa9082487e27857490fae26aa62e992/framework/src/org/apache/cordova/AllowList.java#L123", 0,
                "^((\\*|[A-Za-z-]+):(//)?)?(\\*|((\\*\\.)?[^*/:]+))?(:(\\d+))?(/.*)?");
        e("https://github.com/apache/incubator-seata/blob/d262f4b9871f396ca77be74db8b52bd6ae4b7556/common/src/main/java/org/apache/seata/common/util/DurationUtil.java#L33", 0,
                "^([\\+\\-]?\\d+)([a-zA-Z]{1,2})$");
        e("https://github.com/apache/incubator-seata/blob/d262f4b9871f396ca77be74db8b52bd6ae4b7556/common/src/main/java/org/apache/seata/common/util/DurationUtil.java#L34", 0,
                "^[\\+\\-]?P.*$");
        e("https://github.com/apache/incubator-seata/blob/d262f4b9871f396ca77be74db8b52bd6ae4b7556/common/src/main/java/org/apache/seata/common/util/NetAddressValidatorUtil.java#L37", 0,
                "^" + "(25[0-5]|2[0-4]\\d|[0-1]?\\d?\\d)" + "(\\.(25[0-5]|2[0-4]\\d|[0-1]?\\d?\\d)){3}" + "$");
        e("https://github.com/apache/incubator-seata/blob/d262f4b9871f396ca77be74db8b52bd6ae4b7556/common/src/main/java/org/apache/seata/common/util/NetAddressValidatorUtil.java#L41", 0,
                "^" + "(?:[0-9a-fA-F]{1,4}:){7}" + "[0-9a-fA-F]{1,4}" + "$");
        e("https://github.com/apache/incubator-seata/blob/d262f4b9871f396ca77be74db8b52bd6ae4b7556/common/src/main/java/org/apache/seata/common/util/NetAddressValidatorUtil.java#L44", 0,
                "^" + "(" + "(?:[0-9A-Fa-f]{1,4}" + "(?::[0-9A-Fa-f]{1,4})*)?" + ")" + "::" + "("
                    + "(?:[0-9A-Fa-f]{1,4}" + "(?::[0-9A-Fa-f]{1,4})*)?" + ")" + "$");
        e("https://github.com/apache/incubator-seata/blob/d262f4b9871f396ca77be74db8b52bd6ae4b7556/common/src/main/java/org/apache/seata/common/util/NetAddressValidatorUtil.java#L48", 0,
                "^" + "(" + "(?:[0-9A-Fa-f]{1,4}" + "(?::[0-9A-Fa-f]{1,4})*)?" + ")" + "::" + "("
                    + "(?:[0-9A-Fa-f]{1,4}:" + "(?:[0-9A-Fa-f]{1,4}:)*)?" + ")" + "$");
        e("https://github.com/apache/incubator-seata/blob/d262f4b9871f396ca77be74db8b52bd6ae4b7556/server/src/main/java/org/apache/seata/server/filter/XSSHttpRequestFilter.java#L61", CASE_INSENSITIVE,
                "(on){" + ON_REPEAT_LIMIT + ",}");
        e("https://github.com/apache/incubator-seata/blob/d262f4b9871f396ca77be74db8b52bd6ae4b7556/server/src/main/java/org/apache/seata/server/filter/XSSHttpRequestFilter.java#L63", CASE_INSENSITIVE,
                "\\bon([a-zA-Z0-9]{1," + MAX_EVENT_HANDLER_LENGTH + "}?)\\s*=\\s*['\"][^'\"]*['\"]");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L159", 0, "AD\\d{10}[A-Z0-9]{12}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L160", 0, "AE\\d{21}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L161", 0, "AL\\d{10}[A-Z0-9]{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L162", 0, "AT\\d{18}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L163", 0, "AZ\\d{2}[A-Z]{4}[A-Z0-9]{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L164", 0, "BA\\d{18}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L165", 0, "BE\\d{14}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L166", 0, "BG\\d{2}[A-Z]{4}\\d{6}[A-Z0-9]{8}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L167", 0, "BH\\d{2}[A-Z]{4}[A-Z0-9]{14}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L168", 0, "BI\\d{25}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L169", 0, "BR\\d{25}[A-Z]{1}[A-Z0-9]{1}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L170", 0, "BY\\d{2}[A-Z0-9]{4}\\d{4}[A-Z0-9]{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L171", 0, "CH\\d{7}[A-Z0-9]{12}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L172", 0, "CR\\d{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L173", 0, "CY\\d{10}[A-Z0-9]{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L174", 0, "CZ\\d{22}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L175", 0, "DE\\d{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L176", 0, "DJ\\d{25}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L177", 0, "DK\\d{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L178", 0, "DO\\d{2}[A-Z0-9]{4}\\d{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L179", 0, "EE\\d{18}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L180", 0, "EG\\d{27}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L181", 0, "ES\\d{22}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L182", 0, "\\d{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L183", 0, "FK\\d{2}[A-Z]{2}\\d{12}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L184", 0, "FO\\d{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L185", 0, "\\d{12}[A-Z0-9]{11}\\d{2}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L186", 0, "\\d{2}[A-Z]{4}\\d{14}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L187", 0, "GE\\d{2}[A-Z]{2}\\d{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L188", 0, "GI\\d{2}[A-Z]{4}[A-Z0-9]{15}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L189", 0, "GL\\d{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L190", 0, "GR\\d{9}[A-Z0-9]{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L191", 0, "GT\\d{2}[A-Z0-9]{24}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L192", 0, "HN\\d{2}[A-Z]{4}\\d{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L193", 0, "HR\\d{19}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L194", 0, "HU\\d{26}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L195", 0, "IE\\d{2}[A-Z]{4}\\d{14}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L196", 0, "IL\\d{21}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L197", 0, "IQ\\d{2}[A-Z]{4}\\d{15}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L198", 0, "IS\\d{24}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L199", 0, "IT\\d{2}[A-Z]{1}\\d{10}[A-Z0-9]{12}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L200", 0, "JO\\d{2}[A-Z]{4}\\d{4}[A-Z0-9]{18}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L201", 0, "KW\\d{2}[A-Z]{4}[A-Z0-9]{22}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L202", 0, "KZ\\d{5}[A-Z0-9]{13}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L203", 0, "LB\\d{6}[A-Z0-9]{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L204", 0, "LC\\d{2}[A-Z]{4}[A-Z0-9]{24}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L205", 0, "LI\\d{7}[A-Z0-9]{12}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L206", 0, "LT\\d{18}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L207", 0, "LU\\d{5}[A-Z0-9]{13}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L208", 0, "LV\\d{2}[A-Z]{4}[A-Z0-9]{13}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L209", 0, "LY\\d{23}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L210", 0, "MC\\d{12}[A-Z0-9]{11}\\d{2}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L211", 0, "MD\\d{2}[A-Z0-9]{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L212", 0, "ME\\d{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L213", 0, "MK\\d{5}[A-Z0-9]{10}\\d{2}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L214", 0, "MN\\d{18}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L215", 0, "MR\\d{25}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L216", 0, "MT\\d{2}[A-Z]{4}\\d{5}[A-Z0-9]{18}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L217", 0, "MU\\d{2}[A-Z]{4}\\d{19}[A-Z]{3}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L218", 0, "NI\\d{2}[A-Z]{4}\\d{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L219", 0, "NL\\d{2}[A-Z]{4}\\d{10}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L220", 0, "NO\\d{13}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L221", 0, "OM\\d{5}[A-Z0-9]{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L222", 0, "PK\\d{2}[A-Z]{4}[A-Z0-9]{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L223", 0, "PL\\d{26}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L224", 0, "PS\\d{2}[A-Z]{4}[A-Z0-9]{21}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L225", 0, "PT\\d{23}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L226", 0, "QA\\d{2}[A-Z]{4}[A-Z0-9]{21}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L227", 0, "RO\\d{2}[A-Z]{4}[A-Z0-9]{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L228", 0, "RS\\d{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L229", 0, "RU\\d{16}[A-Z0-9]{15}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L230", 0, "SA\\d{4}[A-Z0-9]{18}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L231", 0, "SC\\d{2}[A-Z]{4}\\d{20}[A-Z]{3}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L232", 0, "SD\\d{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L233", 0, "SE\\d{22}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L234", 0, "SI\\d{17}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L235", 0, "SK\\d{22}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L236", 0, "SM\\d{2}[A-Z]{1}\\d{10}[A-Z0-9]{12}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L237", 0, "SO\\d{21}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L238", 0, "ST\\d{23}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L239", 0, "SV\\d{2}[A-Z]{4}\\d{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L240", 0, "TL\\d{21}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L241", 0, "TN\\d{22}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L242", 0, "TR\\d{8}[A-Z0-9]{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L243", 0, "UA\\d{8}[A-Z0-9]{19}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L244", 0, "VA\\d{20}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L245", 0, "VG\\d{2}[A-Z]{4}\\d{16}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L246", 0, "XK\\d{18}");
        e("https://github.com/apache/commons-validator/blob/75de047736250f91e7e7654e4c6dbefd2bc3132a/src/main/java/org/apache/commons/validator/routines/IBANValidator.java#L247", 0, "YE\\d{2}[A-Z]{4}\\d{4}[A-Z0-9]{18}");
        // Hand-written rows for flag scopes on the backtracking tier, where
        // grippo reads the s flag from the pattern's text.
        e("regression:flag-in-group", 0, "(?:(?s).)(?=x)x");
        e("regression:flag-in-capture", 0, "((?s).)(?=x)x");
        e("regression:flag-ends-with-group", 0, "(?:(?s).).(?=x)");
        e("regression:flag-off-in-group", 0, "(?s)(?:(?-s).)(?=x)");
        e("regression:flag-across-branches", 0, "(?:(?s)a|.)(?=x)");
        e("regression:scoped-flag-in-group", 0, "(?:(?s:.)).(?=x)");
        e("regression:linebreak-gives-back", 0, "\\A\\R\\n\\z");
        e("regression:linebreak-in-group", 0, "(?:\\R){2}");
        // \b and \B on the backtracking tier, which has no (?-u:...) group.
        e("regression:boundary-lookahead", 0, "\\bfoo(?=\\.)");
        e("regression:boundary-lookbehind", 0, "(?<=a)\\b\\w+");
        e("regression:boundary-not", 0, "\\B\\w(?!\\w)");
        e("regression:boundary-possessive", 0, "\\b\\w++\\b");
        // An empty class next to an optional group, which leaves the pattern's shortest match unknown.
        e("regression:impossible-class-empty", 0, "(\\d|[a&&[^a]]b)? *?");
    }

    /** Sample text every pattern runs over, in the shapes the sources read. */
    static final String[] HAYS = {
        "user.name+tag@example.com",
        "\"quoted user\"@[192.168.0.1]",
        "http://user:pass@www.example.org:8080/path/to/file.html?q=1#frag",
        "[2001:db8::1]:443 [IPv6:2001:db8::1] IPv6:FE80::1",
        "fe80::1%eth0 ::ffff:10.0.0.1 127.0.0.1:20880 10.0.0.1.2.3",
        "DE89370400440532013000 GB82WEST12345698765432 FR1420041010050500013M02606",
        "1y2mo3w4d5h6m7s8ms9us10ns P1Y2M3DT4H5M6S P2W P0001-02-03T04:05:06",
        "MemTotal:       16303428 kB",
        "-----BEGIN CERTIFICATE-----\r\nMIIBszCCAVmgAwIBAgIU\r\n-----END CERTIFICATE-----\r\n",
        ">ONE Homo sapiens\nagggtaaacattttaccctgggtaaa\ntttaccct\n",
        "<img src=x onerror = 'alert(1)'> ONONONONON",
        "/C:/Users//data///file.txt",
        "Digest realm=\"x\", nonce=\"abc\", qop=auth",
        "a, b ,c ,  d",
        "Gr\u00fc\u00dfe, \u0395\u03bb\u03bb\u03ac\u03b4\u03b1! \u0663 \u00e9t\u00e9\u2028end\r\n",
        "2.5.0-SNAPSHOT 1_2 ISSN 0317-8471 9770317847001 ma ab_1 x\n",
        "{name}/{id:\\d+}/files ftp:*.example.com/*",
        "+5m -10s P1D",
        "a\nxb\rx\u2028x\n\nx",
        "\r\n",
    };

    static String flagNames(int flags) {
        List<String> names = new ArrayList<>();
        if ((flags & Pattern.CASE_INSENSITIVE) != 0) names.add("CASE_INSENSITIVE");
        if ((flags & Pattern.UNICODE_CHARACTER_CLASS) != 0) names.add("UNICODE_CHARACTER_CLASS");
        return String.join(",", names);
    }

    /** The flags as the inline group they are equivalent to. */
    static String inline(int flags) {
        String letters = ((flags & Pattern.CASE_INSENSITIVE) != 0 ? "i" : "")
                + ((flags & Pattern.UNICODE_CHARACTER_CLASS) != 0 ? "U" : "");
        return letters.isEmpty() ? "" : "(?" + letters + ")";
    }

    static void json(StringBuilder out, String s) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < 0x20 || c > 0x7e) {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        out.append('"');
    }

    /** The UTF-8 byte offset of UTF-16 index i, or -1 between a surrogate pair. */
    static int utf8(String s, int i) {
        if (i > 0 && i < s.length() && Character.isLowSurrogate(s.charAt(i))
                && Character.isHighSurrogate(s.charAt(i - 1))) {
            return -1;
        }
        return s.substring(0, i).getBytes(StandardCharsets.UTF_8).length;
    }

    public static void main(String[] args) throws IOException {
        List<Entry> entries = ENTRIES;
        String[] hays = HAYS;
        if (args.length > 0 && args[0].equals("stdin")) {
            entries = new ArrayList<>();
            List<String> given = new ArrayList<>();
            BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            for (String line; (line = in.readLine()) != null; ) {
                if (line.length() < 2) continue;
                String text = new String(Base64.getDecoder().decode(line.substring(2)), StandardCharsets.UTF_8);
                if (line.startsWith("P ")) entries.add(new Entry("generated", 0, text));
                if (line.startsWith("H ")) given.add(text);
            }
            if (!given.isEmpty()) hays = given.toArray(new String[0]);
        }
        StringBuilder out = new StringBuilder();
        for (Entry entry : entries) {
            String pattern = inline(entry.flags()) + entry.pattern();
            out.append("{\"source\":");
            json(out, entry.source());
            out.append(",\"licence\":");
            json(out, entry.source().startsWith("https://") ? "Apache-2.0" : "");
            out.append(",\"flags\":");
            json(out, flagNames(entry.flags()));
            out.append(",\"pattern\":");
            json(out, pattern);
            Pattern compiled;
            try {
                compiled = Pattern.compile(pattern);
            } catch (PatternSyntaxException e) {
                out.append(",\"error\":");
                json(out, e.getDescription());
                out.append("}\n");
                continue;
            }
            out.append(",\"matches\":[");
            for (int h = 0; h < hays.length; h++) {
                if (h > 0) out.append(',');
                out.append('[');
                Matcher m = compiled.matcher(hays[h]);
                boolean first = true;
                while (m.find()) {
                    if (!first) out.append(',');
                    first = false;
                    out.append('[').append(utf8(hays[h], m.start())).append(',')
                            .append(utf8(hays[h], m.end())).append(']');
                }
                out.append(']');
            }
            out.append("]}\n");
        }
        out.append("{\"jdk\":");
        json(out, System.getProperty("java.vendor") + " " + System.getProperty("java.runtime.version"));
        out.append(",\"hays\":[");
        for (int h = 0; h < hays.length; h++) {
            if (h > 0) out.append(',');
            json(out, hays[h]);
        }
        out.append("]}\n");
        System.out.print(out);
    }
}
