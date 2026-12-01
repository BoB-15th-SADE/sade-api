"""MyBatis execution sites connect API call paths to configured databases."""

from sade_code_worker.github_source_reader import GitHubSourceReader, SourceSnapshot
from sade_code_worker.scan import scan_snapshot
from sade_code_worker.scan.contract_validation import validate_artifacts
from sade_code_worker.analysis.sensitive.validation import validate_flow as validate_sensitive_flow


def _flow(files: dict[str, str], *, configured: bool = True) -> dict:
    if configured:
        files = {**files, "app/src/main/resources/application.yml":
                 "spring:\n  datasource:\n    url: jdbc:postgresql://db:5432/shop\n"}
    artifacts = scan_snapshot(SourceSnapshot(
        "example/shop", "https://github.com/example/shop", "a" * 40, None, files), "mybatis-access")
    validate_artifacts(artifacts)
    validate_sensitive_flow(artifacts["code_flow.json"], [])
    return artifacts["code_flow.json"]


def _edges(flow: dict) -> list[dict]:
    return [edge for edge in flow["edges"] if edge["kind"] == "database_access"]


def test_source_reader_includes_main_mapper_xml_but_not_test_xml():
    assert GitHubSourceReader._wanted("app/src/main/resources/mapper/UserMapper.xml", None)
    assert GitHubSourceReader._wanted("app/src/main/java/x/UserMapper.xml", None)
    assert not GitHubSourceReader._wanted("app/src/test/resources/mapper/UserMapper.xml", None)


def test_annotated_mapper_call_reached_through_service():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Mapper;
            import org.apache.ibatis.annotations.Select;
            @Mapper interface UserMapper {
              @Select("SELECT email FROM users WHERE id = #{id}") String find(long id);
            }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserService service;
              @GetMapping("/users") String users() { return service.user(); }
            }
            @Service class UserService {
              private UserMapper mapper;
              String user() { return mapper.find(1); }
            }''',
    })
    edge = _edges(flow)[0]
    assert len(_edges(flow)) == 1
    assert edge["entry_api"] == {"method": "GET", "path": "/users"}
    assert edge["resolution"] == "resolved"
    assert edge["database"]["technology"] == "mybatis"
    assert edge["database"]["execution"] == {"type_name": "UserMapper", "method_name": "find"}
    assert edge["database"]["operation"] == "read"
    assert edge["database"]["tables"] == [{"name": "users"}]
    assert edge["database"]["query"]["statement"] == "SELECT email FROM users WHERE id = ?"


def test_mapper_sql_join_records_all_read_tables():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Mapper;
            import org.apache.ibatis.annotations.Select;
            @Mapper interface UserMapper {
              @Select("SELECT * FROM users u JOIN orders o ON o.user_id = u.id") Object all();
            }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @GetMapping("/users") Object all() { return mapper.all(); }
            }''',
    })
    detail = _edges(flow)[0]["database"]
    assert detail["tables"] == [{"name": "users"}, {"name": "orders"}]
    assert detail["statements"] == [{
        "command": "SELECT", "tables_complete": True,
        "tables": [{"name": "users", "access": "read"}, {"name": "orders", "access": "read"}],
    }]


def test_mapper_sql_verb_wins_over_annotation_name():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Mapper;
            import org.apache.ibatis.annotations.Select;
            @Mapper interface UserMapper {
              @Select("INSERT INTO users (id) VALUES (1) RETURNING id") int add();
            }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @PostMapping("/users") int add() { return mapper.add(); }
            }''',
    })
    detail = _edges(flow)[0]["database"]
    assert detail["operation"] == "write"
    assert detail["statements"][0]["command"] == "INSERT"


def test_xml_mapper_statement_supplies_write_table_and_source():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Mapper;
            @Mapper interface UserMapper { void remove(long id); }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @DeleteMapping("/users") String remove() { mapper.remove(1); return "ok"; }
            }''',
        "app/src/main/resources/mapper/UserMapper.xml": '''<?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
            <mapper namespace="x.UserMapper">
              <delete id="remove">DELETE FROM users WHERE id = #{id}</delete>
            </mapper>''',
    })
    edge = _edges(flow)[0]
    assert edge["database"]["operation"] == "write"
    assert edge["database"]["tables"] == [{"name": "users"}]
    assert any(item["file"].endswith("UserMapper.xml") and item["line"] == 4 for item in edge["evidence"])


def test_sql_session_statement_id_uses_xml_mapping():
    flow = _flow({
        "app/src/main/java/x/Users.java": '''package x;
            import org.apache.ibatis.session.SqlSession;
            @RestController class Users {
              private SqlSession session;
              @GetMapping("/users") Object users() {
                return session.selectOne("x.UserMapper.find", 1);
              }
            }''',
        "app/src/main/resources/mapper/UserMapper.xml": '''<mapper namespace="x.UserMapper">
              <select id="find">SELECT email FROM users WHERE id = #{id}</select>
            </mapper>''',
    })
    edge = _edges(flow)[0]
    assert edge["database"]["execution"] == {
        "type_name": "org.apache.ibatis.session.SqlSession", "method_name": "selectOne"}
    assert edge["database"]["operation"] == "read"
    assert edge["database"]["tables"] == [{"name": "users"}]


def test_dynamic_xml_keeps_operation_without_guessing_table_or_query():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Mapper;
            @Mapper interface UserMapper { String find(boolean archived); }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @GetMapping("/users") String users() { return mapper.find(false); }
            }''',
        "app/src/main/resources/mapper/UserMapper.xml": '''<mapper namespace="x.UserMapper">
              <select id="find">SELECT * FROM
                <choose><when test="archived">archived_users</when><otherwise>users</otherwise></choose>
              </select>
            </mapper>''',
    })
    detail = _edges(flow)[0]["database"]
    assert detail["operation"] == "read"
    assert detail["tables"] is None
    assert "query" not in detail


def test_mapstruct_mapper_is_not_a_database_access():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.mapstruct.Mapper;
            @Mapper interface UserMapper { String convert(String value); }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @GetMapping("/users") String users() { return mapper.convert("x"); }
            }''',
    })
    assert _edges(flow) == []


def test_annotated_mapper_without_datasource_keeps_unresolved_destination():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Mapper;
            import org.apache.ibatis.annotations.Insert;
            @Mapper interface UserMapper {
              @Insert("INSERT INTO users (name) VALUES (#{name})") void add(String name);
            }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @PostMapping("/users") String users() { mapper.add("x"); return "ok"; }
            }''',
    }, configured=False)
    edge = _edges(flow)[0]
    assert edge["to"] is None
    assert edge["resolution"] == "unresolved"
    assert edge["database"]["operation"] == "write"
    assert edge["database"]["tables"] == [{"name": "users"}]


def test_xml_mapper_without_mapper_annotation_is_linked_by_namespace():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": 'package x; interface UserMapper { String find(); }',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @GetMapping("/users") String users() { return mapper.find(); }
            }''',
        "app/src/main/resources/mapper/UserMapper.xml": '''<mapper namespace="x.UserMapper">
              <select id="find">SELECT name FROM users</select>
            </mapper>''',
    })
    assert _edges(flow)[0]["database"]["tables"] == [{"name": "users"}]


def test_dynamic_annotation_keeps_operation_without_static_sql():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Mapper;
            import org.apache.ibatis.annotations.Select;
            @Mapper interface UserMapper {
              @Select("<script>SELECT * FROM <if test='archived'>archived_</if>users</script>") String find();
            }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @GetMapping("/users") String users() { return mapper.find(); }
            }''',
    })
    detail = _edges(flow)[0]["database"]
    assert detail["operation"] == "read"
    assert detail["tables"] is None
    assert "query" not in detail


def test_orphan_mapper_call_keeps_service_database_edge_without_entry_api():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Mapper;
            import org.apache.ibatis.annotations.Delete;
            @Mapper interface UserMapper {
              @Delete("DELETE FROM users") void clear();
            }''',
        "app/src/main/java/x/Cleanup.java": '''package x;
            class Cleanup {
              private UserMapper mapper;
              void run() { mapper.clear(); }
            }''',
    })
    edges = _edges(flow)
    assert len(edges) == 1
    assert "entry_api" not in edges[0]
    assert edges[0]["database"]["operation"] == "write"


def test_mapper_datasource_annotation_selects_named_database():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import com.baomidou.dynamic.datasource.annotation.DS;
            import org.apache.ibatis.annotations.Mapper;
            import org.apache.ibatis.annotations.Select;
            @Mapper @DS("replica") interface UserMapper {
              @Select("SELECT name FROM users") String find();
            }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @GetMapping("/users") String users() { return mapper.find(); }
            }''',
        "app/src/main/resources/application.yml": '''spring:
  datasource:
    dynamic:
      primary: master
      datasource:
        master:
          url: jdbc:postgresql://master:5432/shop
        replica:
          url: jdbc:postgresql://replica:5432/shop
''',
    }, configured=False)
    edge = _edges(flow)[0]
    assert flow["nodes"][edge["to"]]["host"] == "replica"
    assert edge["resolution"] == "resolved"


def test_sql_session_without_statement_definition_keeps_access_unresolved():
    flow = _flow({
        "app/src/main/java/x/Users.java": '''package x;
            import org.apache.ibatis.session.SqlSession;
            @RestController class Users {
              private SqlSession session;
              @GetMapping("/users") Object users(String statement) {
                return session.selectOne(statement);
              }
            }''',
    })
    detail = _edges(flow)[0]["database"]
    assert detail["technology"] == "mybatis"
    assert detail["operation"] == "read"
    assert detail["tables"] is None
    assert "query" not in detail


def test_wildcard_imported_mybatis_annotations_are_detected():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.*;
            @Mapper interface UserMapper {
              @Select("SELECT name FROM users") String find();
            }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @GetMapping("/users") String users() { return mapper.find(); }
            }''',
    })
    assert _edges(flow)[0]["database"]["tables"] == [{"name": "users"}]


def test_mybatis_does_not_claim_mongodb_only_destination():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Mapper;
            import org.apache.ibatis.annotations.Select;
            @Mapper interface UserMapper {
              @Select("SELECT name FROM users") String find();
            }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @GetMapping("/users") String users() { return mapper.find(); }
            }''',
        "app/src/main/resources/application.yml": "spring:\n  data:\n    mongodb:\n      uri: mongodb://mongo:27017/shop\n",
    }, configured=False)
    edge = _edges(flow)[0]
    assert edge["to"] is None
    assert edge["resolution"] == "unresolved"


def test_conflicting_annotation_and_xml_do_not_choose_a_table():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Mapper;
            import org.apache.ibatis.annotations.Select;
            @Mapper interface UserMapper {
              @Select("SELECT name FROM current_users") String find();
            }''',
        "app/src/main/java/x/Users.java": '''package x;
            @RestController class Users {
              private UserMapper mapper;
              @GetMapping("/users") String users() { return mapper.find(); }
            }''',
        "app/src/main/resources/mapper/UserMapper.xml": '''<mapper namespace="x.UserMapper">
              <select id="find">SELECT name FROM archived_users</select>
            </mapper>''',
    })
    detail = _edges(flow)[0]["database"]
    assert detail["tables"] is None
    assert "query" not in detail


def test_sql_session_get_mapper_chain_reaches_mapper_sql():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Select;
            interface UserMapper {
              @Select("SELECT name FROM users WHERE id = #{id}") String find(long id);
            }''',
        "app/src/main/java/x/Users.java": '''package x;
            import org.apache.ibatis.session.SqlSession;
            @RestController class Users {
              private SqlSession session;
              @GetMapping("/users") String users() {
                return session.getMapper(UserMapper.class).find(1);
              }
            }''',
    })
    edge = _edges(flow)[0]
    assert len(_edges(flow)) == 1
    assert edge["database"]["execution"] == {"type_name": "UserMapper", "method_name": "find"}
    assert edge["database"]["tables"] == [{"name": "users"}]


def test_sql_session_conflicting_xml_and_annotation_leave_table_unknown():
    flow = _flow({
        "app/src/main/java/x/UserMapper.java": '''package x;
            import org.apache.ibatis.annotations.Select;
            interface UserMapper {
              @Select("SELECT name FROM current_users") String find();
            }''',
        "app/src/main/java/x/Users.java": '''package x;
            import org.apache.ibatis.session.SqlSession;
            @RestController class Users {
              private SqlSession session;
              @GetMapping("/users") Object users() {
                return session.selectOne("x.UserMapper.find");
              }
            }''',
        "app/src/main/resources/mapper/UserMapper.xml": '''<mapper namespace="x.UserMapper">
              <select id="find">SELECT name FROM archived_users</select>
            </mapper>''',
    })
    detail = _edges(flow)[0]["database"]
    assert detail["operation"] == "read"
    assert detail["tables"] is None
    assert "query" not in detail


def test_generator_style_xml_keeps_static_table_around_dynamic_tags():
    # MyBatis Generator mappers wrap fixed SQL in <include>, <if>, <trim> and add <selectKey> to inserts.
    flow = _flow({
        "app/src/main/java/x/MemberMapper.java": '''package x;
            import org.apache.ibatis.annotations.Mapper;
            @Mapper interface MemberMapper { int insert(Object row); Object selectByExample(Object example);
              int updateByPrimaryKeySelective(Object row); }''',
        "app/src/main/java/x/Members.java": '''package x;
            @RestController class Members {
              private MemberMapper mapper;
              @PostMapping("/members") int add() { return mapper.insert(null); }
              @GetMapping("/members") Object list() { return mapper.selectByExample(null); }
              @PutMapping("/members") int edit() { return mapper.updateByPrimaryKeySelective(null); }
            }''',
        "app/src/main/resources/mapper/MemberMapper.xml": '''<mapper namespace="x.MemberMapper">
              <sql id="Base_Column_List">id, username, phone</sql>
              <select id="selectByExample">
                select <if test="distinct">distinct</if> <include refid="Base_Column_List" /> from ums_member
                <if test="_parameter != null"><where>username = #{username}</where></if>
              </select>
              <insert id="insert">
                <selectKey keyProperty="id" order="AFTER" resultType="java.lang.Long">SELECT LAST_INSERT_ID()</selectKey>
                insert into ums_member (username, phone) values (#{username}, #{phone})
              </insert>
              <update id="updateByPrimaryKeySelective">
                update ums_member <set><if test="phone != null">phone = #{phone},</if></set> where id = #{id}
              </update>
            </mapper>''',
    })
    by_entry = {edge["via"][0]["handler"]: edge["database"] for edge in _edges(flow)}
    assert by_entry["add"]["operation"] == "write" and by_entry["add"]["tables"] == [{"name": "ums_member"}]
    assert by_entry["list"]["operation"] == "read" and by_entry["list"]["tables"] == [{"name": "ums_member"}]
    assert by_entry["edit"]["operation"] == "write" and by_entry["edit"]["tables"] == [{"name": "ums_member"}]
    # the text around dynamic tags is not the statement that runs, so no exact query is claimed
    assert all("query" not in detail for detail in by_entry.values())
