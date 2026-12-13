# Interview preparation (first 20 questions)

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

# Questions 21 to 40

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
