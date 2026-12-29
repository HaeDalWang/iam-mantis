# iam-mantis

**AWS 정책을 고쳤습니다. 전에는 못 하던 일 중 무엇을 이제 할 수 있게 됐을까요?**

iam-mantis는 그 답을 실제 요청 하나로 보여 줍니다. 정책 파일이나 Terraform plan을 읽고, 인터넷도 AWS 계정도 쓰지 않습니다.

[English](README.md) · [작동 원리(한국어)](docs/HOW-IT-WORKS.html)

## 왜 필요한가

"업로드도 되게 해 주세요"처럼 보이는 변경입니다.

```diff
-  "Action": "s3:GetObject",
+  "Action": "s3:*Object",
```

```console
$ iam-mantis diff old.json new.json
● New access: 4 actions (4 write)

  actions  s3:DeleteObject, s3:PutObject, s3:ReplicateObject, s3:RestoreObject
  example  s3:DeleteObject on arn:aws:s3:::acme-reports/x
  allowed  new:Reports
  before   no statement allowed it

● Wildcards also cover actions AWS adds later: s3:*Object
```

삭제까지 열렸습니다. 글자 비교는 어떤 글자가 바뀌었는지만 알려 줍니다. 무엇이 허용되는지는 와일드카드, `NotAction`, 조건, 변수, 다른 Deny까지 함께 따져야 나옵니다.

## 하는 일

- **글자가 아니라 뜻을 비교합니다.** 문장을 나누거나 Terraform 리소스 이름을 바꾼 것은 변경이 아닙니다. IP 범위를 한 비트 넓힌 것은 변경입니다.
- **실제 요청을 보여 줍니다.** 누가, 어떤 액션을, 어디에, 어떤 조건에서 할 수 있는지 나옵니다. 따로 짠 판정기가 다시 확인한 것만 보여 줍니다.
- **사고가 나는 정책을 읽습니다.** 역할 권한, SCP, 권한 경계, 신뢰 정책, S3·KMS·SQS·Lambda 같은 리소스 정책을 다룹니다.
- **모르면 모른다고 합니다.** 판단하지 못한 것은 목록으로 보여 주고 종료 코드 2를 냅니다.

## PR에서 쓰기

```sh
terraform plan -out tfplan
terraform show -json tfplan | iam-mantis plan - --forbid public --forbid secrets
```

`--forbid`를 쓰면 금지한 것이 열릴 때만 실패합니다. 쓰지 않으면 새 접근이 하나라도 있을 때 실패합니다.

| `--forbid` | 이런 것이 열리면 실패 |
|---|---|
| `public` | 버킷, 키, 함수, 역할이 모르는 사람에게 열림 (로그인 안 한 사람, 아무 AWS 계정, 아무 GitHub 저장소) |
| `secrets` | Secrets Manager나 SSM Parameter Store의 값 읽기 |
| `escalation` | 자기 권한을 바꾸는 방법, 또는 모든 역할에 대한 `iam:PassRole`·`sts:AssumeRole` |
| `data-read` | 저장된 데이터 읽기 (AWS 분류 기준) |
| `never.json` | 직접 만든 목록: Deny 문장만 든 정책 파일 |

GitHub Action 설정은 [영어 README](README.md#in-a-pull-request)에 있습니다.

## 설치

Rust 1.88 이상이 있으면 이렇게 설치합니다.

```sh
cargo install --git https://github.com/HaeDalWang/iam-mantis
```

Linux, macOS, Windows용 파일은 [릴리스 페이지](https://github.com/HaeDalWang/iam-mantis/releases)에 있습니다.

## 믿기 전에 알아 둘 것

- 정책끼리 비교합니다. 계정 전체를 보지 않습니다. "새 접근"이라도 다른 정책이나 SCP가 막고 있을 수 있습니다.
- 전수 조사, 다른 오픈소스 판정기, AWS 정책 시뮬레이터, Access Analyzer와 [대조](docs/ARCHITECTURE.md#how-we-know-it-is-right)했습니다. AWS 대조는 무작위 S3 정책으로만 했으므로 다른 서비스는 덜 검증됐습니다.
- 역할을 넘겨받아 관리자가 되는 식의 여러 단계 공격은 따라가지 않습니다.
- `NotPrincipal`, CloudFormation, CDK는 지원하지 않습니다.

틀린 답을 찾으면 [이슈](https://github.com/HaeDalWang/iam-mantis/issues/new/choose)로 알려 주세요. 한국어로 써도 됩니다.
