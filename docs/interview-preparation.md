# Interview preparation

Answers describe the code as it is. Say "not implemented" or "not tested yet" where the README says so.

## SBOM and matching
**1. Why not compare versions as strings?** Text ordering puts "1.10.0" before "1.9.0". `matching.py` uses PEP 440 for PyPI, SemVer for npm, Go and Cargo, and a port of Maven's ordering in `maven.py`.

**2. Why use PURL instead of the package name?** Names repeat across ecosystems. A PURL such as `pkg:pypi/requests@2.31.0` gives ecosystem, name and version. `sbom.identity` turns it into (ecosystem, name, version).

**3. How is "affected" decided?** An OSV record lists events: introduced, fixed, last_affected. `in_range` sorts them and walks through, switching affected on and off. An explicit version list is also checked.

**4. What if the rule cannot be evaluated?** The result is UNKNOWN, never confirmed. Examples: a Git range, a missing version, an ecosystem without a comparator. Unsupported ecosystems such as NuGet are listed as unchecked, not clean.

**5. What happens when two sources give the same vulnerability?** `merge.groups` joins advisories that share an ID or alias, including through a chain. Descriptions are never compared. If one source says affected and another says not, the finding is POTENTIALLY_AFFECTED. Withdrawn advisories are dropped.

**6. How do you find the dependency path?** A breadth-first search from the root component gives the shortest path. Length 2 is direct; longer is transitive; unreachable is unknown. A missing edge is never invented.

## Risk
**7. CVSS vs EPSS vs KEV?** CVSS is technical severity. EPSS is a predicted chance of exploitation in the next 30 days. KEV is CISA's list of vulnerabilities known to be exploited. They answer different questions.

**8. How is the score built?** CVSS 40, KEV 25, EPSS 20, application criticality 10, direct/transitive 5 (`risk.py`). These weights are my choice, not a standard. Missing signals are listed and add to `score_max`; they are not counted as zero. CVSS 9 or more, or KEV, gives at least HIGH.

**9. Limits of this score?** It ignores whether the vulnerable code is reachable or exposed, and EPSS data is only as fresh as the last scan.

## Backend and security
**10. How is tenant isolation done?** Every query filters by the tenant from the login. `sboms` has a composite foreign key so an SBOM cannot point at another tenant's application. Graph queries take the tenant as a parameter. Tests check that a second tenant gets 404 and empty results.

**11. How does login work?** Argon2id password hashes, a JWT signed with HS256 that expires after an hour. The role is read from the database on every request. Five wrong passwords per address and email block attempts for 15 minutes, but only inside one process.

**12. Why a job table instead of background tasks?** Jobs survive restarts. `FOR UPDATE SKIP LOCKED` lets several workers run without taking the same job, and stale jobs are re-claimed.

**13. What stops duplicate uploads?** A unique constraint on (application, SHA-256 of the file); the API returns 409.

**14. How do you prevent injection?** SQLAlchemy parameters, fixed Cypher with parameters, and the LLM never writes queries.

## Graph, search and AI
**15. What is in the graph?** Application, SBOM, Component and Vulnerability nodes, with APPLICATION_HAS_SBOM, SBOM_CONTAINS, DEPENDS_ON and COMPONENT_AFFECTED_BY. Its queries have not been run against a real Neo4j yet.

**16. What is hybrid search here?** BM25 keyword ranking plus, if installed, MiniLM embeddings, merged by reciprocal rank fusion (k = 60), which combines ranks rather than raw scores. It runs in memory, not in Neo4j indexes.

**17. How do you stop the assistant inventing things?** Answers are built from stored findings. If an LLM is used, each line must cite evidence, and any ID or version in it must appear in the cited evidence, otherwise the rule-based answer is used. This cannot confirm the meaning is right.

**18. Why is the planner rule-based?** It is predictable and cannot be tricked into unsafe queries, but it understands only certain words.

## Honest questions
**19. What would you improve first?** Run the Neo4j and Docker tests, add scheduled bulk syncing and CPE matching, add an audit log, and measure retrieval quality.

**20. What was not tested against real services?** OSV, GitHub, NVD, KEV, EPSS, Neo4j, Docker and the embedding model were not run against real services. Matching, scoring, merging, the API with PostgreSQL, and the website build were tested.


## Data engineering
**21. Where is ETL in this project?** Extract: the source calls in `intel.py` and `sources.py`. Transform: `to_osv`, `merge.groups`, `matching.match`. Load: findings in PostgreSQL and the graph. It runs once per scan; scheduled bulk syncing is not built, so say "on-demand ETL".

**22. How do you handle pagination and rate limits?** OSV: batches of 1000 and `next_page_token` loops. GitHub: 50 packages per request, 100 per page, following the `Link` header. NVD: at most 50 CVEs without a key (6.5 seconds apart) and 500 with one; extra CVEs are reported as not looked up. Source failures are recorded and shown, not hidden.

**23. What makes a re-run safe?** Uploads are unique per application and file hash. A scan replaces findings only after fetching and matching succeed. Graph writes delete and recreate that SBOM's nodes. The same data gives the same result.

**24. How do you treat missing data?** As unknown, not zero. KEV unavailable is `None`, shown as "unknown"; only a reachable feed lacking the CVE gives "no". Missing CVSS gives priority UNKNOWN unless KEV applies, and the score range shows what is missing.

## SBOM and graph
**25. Why can a dependency path be "unknown"?** CycloneDX dependency lists can be incomplete. If no path from the root exists, the component is marked unknown rather than assumed direct or absent.

**26. Why use a graph database?** Questions like "which applications reach this vulnerable package, and through what chain?" are path queries. `IMPACT` in `graph.py` uses `shortestPath`. PostgreSQL could do it with recursive queries, so say the graph is a better fit, not the only option. The Neo4j code has not been run yet.

**27. How is the graph kept in step with an SBOM?** Component nodes belong to one SBOM, so a re-sync deletes that SBOM's components and rebuilds them. Removed packages disappear.

## Machine learning and RAG
**28. What is an embedding?** A vector that places similar text close together. MiniLM gives 384 numbers; vectors are normalised, so a dot product is the cosine similarity. It is optional and not run here.

**29. How does BM25 work?** It scores a document higher for rare query words that appear often, with diminishing returns (k1 = 1.5) and a length adjustment (b = 0.75).

**30. Why RRF instead of adding scores?** Keyword and embedding scores are on different scales. RRF adds 1/(60 + rank) from each list, so only order matters.

**31. How could advisory text attack the assistant?** It is untrusted. Descriptions are used for ranking only and are never sent to the LLM; the LLM gets structured evidence, treated as data. Output is also checked.

**32. What can citation checking not do?** It proves an ID or version appears in the cited evidence, not that the sentence is correct. A model could cite correctly and still misstate the meaning.

**33. How would you evaluate retrieval?** Build a small labelled set of questions and correct findings, then measure recall at k and mean reciprocal rank. This is not built.

## Backend and system design
**34. JWT trade-offs?** No session store is needed, but tokens can't be recalled. Here they last one hour, and the user's active status and role are read from the database each request, so disabling someone takes effect at once.

**35. Why Argon2id?** It is memory-hard, which makes mass password guessing costly.

**36. What breaks first at scale?** Assistant and dashboard calls load all of a tenant's findings into memory; ranking is in memory; one worker; NVD limits. Fixes: database-side filtering, a real search index, more workers, a local NVD copy.

**37. How is the Docker setup arranged?** The API runs migrations then starts; the worker waits for the API to be healthy; databases are not published; containers run as non-root. It is not tested yet.

**38. Weak points of the tenant model?** One membership per user, no super admin, and login throttling is per process, so several API copies would each keep their own counts.

## Advanced
**39. What is the most important design decision?** Matching is deterministic and the LLM never decides whether something is affected. Doubt stays visible as UNKNOWN or POTENTIALLY_AFFECTED.

**40. Three-minute demo?** Run the seed, sign in, open Scans for the demo application, show the transitive path and score breakdown, show the graph, then ask the assistant about transitive dependencies and point out the citations and limitations.


## Walking through real results
These use the scan of `log4j-core 2.14.1` in the project's own test run.

**41. Walk me through scanning Log4j 2.14.1.** The upload stores the file and marks `log4j` as direct (path app > log4j). Scan creates a job. The worker asks OSV for advisories, then GitHub, then KEV, EPSS and NVD. `merge.groups` joins records sharing an ID or alias, `matching.match` checks 2.14.1 against each range, and `risk.score` ranks the result. Findings replace the old ones in one step, and the graph is updated if Neo4j is configured.

**42. Why does CVE-2021-44228 score 95?** CVSS 10.0 gives 40, KEV gives 25, EPSS of 0.99999 gives 20, default application criticality 0.5 gives 5, and a direct dependency gives 5. Total 95, shown as "up to 95" because no signal was missing. I checked the EPSS value against FIRST's own API.

**43. Why are some CVSS 7.5 findings MEDIUM but a CVSS 8.6 finding HIGH?** The score mixes signals. A 7.5 gives 30 CVSS points, and with 10 points of context a score near 40 implies an EPSS close to zero. The 8.6 finding scored 64.3, which implies a very high EPSS. That is the point of using more than CVSS, but the weights are my own choice and should be said so.

**44. How did the records for one CVE become one finding?** OSV and GitHub both used the ID GHSA-jfh8-c2jp-5v3q, so they were grouped and shown as one finding with two sources. NVD was attached through the CVE ID. Descriptions were never compared.

**45. What if sources disagree?** On Log4j all three gave CVSS 10. If one said affected and another not, the finding would be POTENTIALLY_AFFECTED. Scores are shown per source, and the highest is used in ranking.

**46. How did you check the results were right?** Unit tests with made-up data, PostgreSQL and Neo4j tests in GitHub Actions, and a real scan compared with known facts: Log4Shell is in KEV, is fixed in 2.15.0, and has a CVSS of 10. I did not independently verify the newer 2026 findings, so I would check their advisory links before relying on them.

## Design questions
**47. What does NVD add when OSV and GitHub already exist?** Those two give package-level version ranges. NVD adds its own CVSS, weakness types (CWE) and analysis status. Its product matching uses CPE names, which are less precise for libraries, so it is used for enrichment here, not to decide whether a package is affected.

**48. What is UNKNOWN versus POTENTIALLY_AFFECTED?** UNKNOWN means the rule could not be evaluated, such as a missing version. POTENTIALLY_AFFECTED means sources disagree or evidence conflicts. Neither is shown as confirmed.

**49. How would you add scheduled syncing? (Not built.)** Keep a checkpoint per source. For NVD, fetch by last-modified date in windows of at most 120 days. Download EPSS and KEV daily in bulk. Store records in PostgreSQL so scans read locally and the NVD request limits stop mattering.

**50. How would you add CPE matching? (Not built.)** Parse NVD's applicability rules (vendor, product, version bounds, AND/OR logic) and compare them with a component's CPE. It is needed for software without ecosystem advisories, and results should be POTENTIALLY_AFFECTED unless the evidence is exact.

**51. What does the SBOM upload check?** It accepts CycloneDX JSON versions 1.4 to 1.7, rejects duplicate references, limits size (10 MB) and component count, and records warnings for missing or invalid PURLs and unknown dependency references. It does not validate against the official JSON schema, and XML is not supported.

## Operations and honesty
**52. What does Docker Compose do here?** It starts PostgreSQL and Neo4j, waits for them to be healthy, runs migrations and the API, then starts the worker and the website. Data lives in volumes, so `docker compose down` keeps it and `down -v` deletes it.

**53. What does a green CI run prove?** The tests pass on a clean machine against real PostgreSQL and Neo4j, the website builds and the images build. It does not prove the live sources are reachable, because the tests use simulated responses.

**54. How are secrets handled?** `.env` is excluded from Git and `SECRET_KEY` must be set or the app will not start. Demo accounts are for local use and the seed refuses to run when `ENVIRONMENT=production`. Weaknesses: one shared signing key with no rotation, and demo passwords appear in the README.

**55. What security tests exist?** Cross-tenant access, forged tokens, viewer permissions, and login throttling. Missing: tests for oversized uploads, malicious XML (XML is not accepted at all), and injection attempts.

**56. How is a transitive vulnerability shown?** Each finding stores the path from the root, shown under the package name, and the graph view highlights what leads to the vulnerable package. The assistant can filter by transitive.

**57. How would you connect an LLM?** Set `LLM_BASE_URL` and `LLM_MODEL` (Ollama's address is `http://localhost:11434/v1`). Without them the assistant still answers using rules. The LLM wording path was tested only with a stand-in.

**58. Is this production-ready?** No. It has not been security audited and has no scheduled sync, audit log, user management screens, backups or monitoring. It is a working, tested prototype.

**59. What is the biggest limitation?** Each scan depends on the sources being reachable at that moment, and findings use only the latest SBOM per application. There is no history of how risk changes over time.

**60. How would you measure performance? (Not built.)** Time SBOM parsing, matching and graph writes at different SBOM sizes, plus query latency, and report the real numbers. I have not done this, so I would not quote throughput figures.