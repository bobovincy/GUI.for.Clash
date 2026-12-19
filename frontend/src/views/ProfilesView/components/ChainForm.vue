<script setup lang="ts">
import { computed, toRefs } from 'vue'
import { useI18n } from 'vue-i18n'

import { useSubscribesStore } from '@/stores'
import { getChainProxyName, validateChains } from '@/utils'

type ChainsType = NonNullable<App.Profile['chainsConfig']>
type GroupsType = App.Profile['proxyGroupsConfig']

interface Props {
  chain: ChainsType[number]
  groups: GroupsType
}

const props = defineProps<Props>()
const { chain } = toRefs(props)

const { t } = useI18n()
const subscribesStore = useSubscribesStore()

const subscribeOptions = computed(() =>
  subscribesStore.subscribes.map((s) => ({
    label: `${s.name} (${s.proxies.length})`,
    value: s.id,
  })),
)

const groupOptions = computed(() =>
  props.groups.map((g) => ({
    label: g.name,
    value: g.id,
  })),
)

const getProxyOptions = (subId?: string) => {
  if (!subId) return []
  const sub = subscribesStore.getSubscribeById(subId)
  if (!sub) return []
  return sub.proxies.map((p) => ({
    label: `${p.name} (${p.type})`,
    value: p.id,
  }))
}

const getHopRoleLabel = (index: number, total: number) => {
  if (index === 0) return t('profile.chains.entry')
  if (index === total - 1) return t('profile.chains.exit')
  return `${t('profile.chains.relay')} #${index}`
}

const handleAddHop = () => {
  const defaultSub = subscribesStore.subscribes[0]
  const defaultProxy = defaultSub?.proxies[0]
  chain.value.hops.push({
    type: 'proxy',
    subId: defaultSub?.id || '',
    id: defaultProxy?.id || '',
    name: defaultProxy?.name || '',
  })
}

const handleRemoveHop = (index: number) => {
  chain.value.hops.splice(index, 1)
}

const handleMoveHop = (index: number, delta: number) => {
  const target = index + delta
  if (target < 0 || target >= chain.value.hops.length) return
  const item = chain.value.hops.splice(index, 1)[0]!
  chain.value.hops.splice(target, 0, item)
}

const handleHopTypeChange = (index: number, type: 'proxy' | 'group') => {
  const hop = chain.value.hops[index]!
  hop.type = type
  if (type === 'group') {
    const g = props.groups[0]
    hop.subId = undefined
    hop.id = g?.id || ''
    hop.name = g?.name || ''
  } else {
    const sub = subscribesStore.subscribes[0]
    const p = sub?.proxies[0]
    hop.subId = sub?.id || ''
    hop.id = p?.id || ''
    hop.name = p?.name || ''
  }
}

const handleSubChange = (index: number, subId: string) => {
  const hop = chain.value.hops[index]!
  hop.subId = subId
  const sub = subscribesStore.getSubscribeById(subId)
  const first = sub?.proxies[0]
  hop.id = first?.id || ''
  hop.name = first?.name || ''
}

const handleProxyChange = (index: number, proxyId: string) => {
  const hop = chain.value.hops[index]!
  const sub = hop.subId ? subscribesStore.getSubscribeById(hop.subId) : undefined
  const found = sub?.proxies.find((p) => p.id === proxyId)
  hop.id = proxyId
  hop.name = found?.name || ''
}

const handleGroupChange = (index: number, groupId: string) => {
  const hop = chain.value.hops[index]!
  const found = props.groups.find((g) => g.id === groupId)
  hop.id = groupId
  hop.name = found?.name || ''
}

const generatedName = computed(() => {
  const exitHop = chain.value.hops[chain.value.hops.length - 1]
  if (!exitHop?.name) return ''
  return getChainProxyName(chain.value, exitHop.name)
})

const validationIssues = computed(() =>
  validateChains({
    chains: [{ ...chain.value, enable: true }],
    groups: props.groups,
    subscribes: subscribesStore.subscribes,
  }),
)
</script>

<template>
  <div class="flex flex-col gap-8">
    <div class="form-item">
      {{ t('profile.chains.name') }} *
      <Input v-model="chain.name" :placeholder="t('profile.chains.namePlaceholder')" autofocus />
    </div>

    <div class="form-item">
      {{ t('profile.chains.enable') }}
      <Switch v-model="chain.enable" />
    </div>

    <div class="form-item">
      <div class="flex items-center gap-4">
        {{ t('profile.chains.skipCertVerify') }}
        <span v-tips="'profile.chains.skipCertVerifyTips'" class="cursor-help opacity-70 text-12">(?)</span>
      </div>
      <Switch v-model="chain.skipCertVerify" />
    </div>

    <div v-if="generatedName" class="form-item">
      {{ t('profile.chains.outputName') }}
      <Tag color="cyan" size="small">{{ generatedName }}</Tag>
    </div>

    <Divider>{{ t('profile.chains.hops') }}</Divider>

    <div class="flex flex-col gap-8">
      <Card v-for="(hop, index) in chain.hops" :key="index">
        <div class="flex items-center gap-8 flex-wrap">
          <Tag :color="index === 0 ? 'green' : index === chain.hops.length - 1 ? 'primary' : 'cyan'" size="small">
            {{ getHopRoleLabel(index, chain.hops.length) }}
          </Tag>

          <Radio
            v-if="index === 0"
            :model-value="hop.type"
            size="small"
            :options="[
              { label: 'profile.chains.hopTypeProxy', value: 'proxy' },
              { label: 'profile.chains.hopTypeGroup', value: 'group' },
            ]"
            @update:model-value="(v: any) => handleHopTypeChange(index, v)"
          />

          <template v-if="hop.type === 'group'">
            <Select
              :model-value="hop.id"
              :options="groupOptions"
              :placeholder="t('profile.chains.selectGroup')"
              size="small"
              class="flex-1 min-w-[180px]"
              @update:model-value="(v: any) => handleGroupChange(index, v)"
            />
          </template>

          <template v-else>
            <Select
              :model-value="hop.subId"
              :options="subscribeOptions"
              :placeholder="t('profile.chains.selectSubscribe')"
              size="small"
              class="min-w-[150px]"
              @update:model-value="(v: any) => handleSubChange(index, v)"
            />
            <Select
              :model-value="hop.id"
              :options="getProxyOptions(hop.subId)"
              :placeholder="t('profile.chains.selectProxy')"
              size="small"
              class="flex-1 min-w-[180px]"
              @update:model-value="(v: any) => handleProxyChange(index, v)"
            />
          </template>

          <div class="ml-auto flex items-center gap-2">
            <Button
              type="text"
              size="small"
              :disabled="index === 0"
              @click="handleMoveHop(index, -1)"
            >
              ↑
            </Button>
            <Button
              type="text"
              size="small"
              :disabled="index === chain.hops.length - 1"
              @click="handleMoveHop(index, 1)"
            >
              ↓
            </Button>
            <Button
              icon="delete"
              type="text"
              size="small"
              @click="handleRemoveHop(index)"
            />
          </div>
        </div>
      </Card>

      <Button type="link" size="small" icon="add" @click="handleAddHop">
        {{ t('profile.chains.addHop') }}
      </Button>
    </div>

    <div v-if="validationIssues.length > 0" class="flex flex-col gap-4 mt-4">
      <div
        v-for="(issue, idx) in validationIssues"
        :key="idx"
        :class="issue.level === 'error' ? 'issue-error' : 'issue-warn'"
        class="text-12"
      >
        [{{ issue.level === 'error' ? '!' : 'i' }}]
        {{ t(`profile.chains.errors.${issue.code}`, { detail: issue.detail || '' }) }}
      </div>
    </div>
  </div>
</template>

<style lang="less" scoped>
.issue-error {
  color: #e53935;
}
.issue-warn {
  color: #d4a017;
}
</style>
