# Built and run only by tools/differential/run.py; never deployed.
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:e180aaae898a345ae78ff75c972c67f5ab4ea94c20587f57f0ac11aa8a04b08a AS build
WORKDIR /src
COPY Backend.csproj Program.cs ./
RUN dotnet publish -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:58897b6b156e7c62003bc29d3c7f6d1f203e29d018fa30dbe7f2bc9d4bf3e065
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_URLS=http://0.0.0.0:8080
USER 1654
ENTRYPOINT ["dotnet", "Backend.dll"]
